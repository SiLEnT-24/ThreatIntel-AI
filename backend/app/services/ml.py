"""Module 1 (ML part): TF-IDF + Random Forest text classifier, with an optional DistilBERT scorer.

* The Random Forest is trained in-process from a small labelled seed corpus (app/services/ml_corpus.py) the first time it is needed.
  Replace the corpus with a real dataset (e.g. SpamAssassin / Enron / Nazario phishing) for production accuracy.
* DistilBERT is OPTIONAL: set USE_DISTILBERT=true and install `transformers` + `torch`. If unavailable it is skipped and reported as such.
* ML output is only an additional, clearly labelled signal; it is capped and never overrides verified threat-intel evidence.
"""
import logging, threading
from ..config import settings
from .ml_corpus import CORPUS

log = logging.getLogger("threatintel")
_lock = threading.Lock()
_model = None          # (vectorizer, forest) or False when unavailable
_bert = None           # HF pipeline or False when unavailable


def _train():
    global _model
    with _lock:
        if _model is not None:
            return _model
        try:
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.feature_extraction.text import TfidfVectorizer
            texts, labels = zip(*CORPUS)
            vec = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=1, sublinear_tf=True, stop_words="english")
            X = vec.fit_transform(texts)
            rf = RandomForestClassifier(n_estimators=200, random_state=42, class_weight="balanced", n_jobs=1)
            rf.fit(X, labels)
            _model = (vec, rf)
        except Exception as e:  # scikit-learn missing or training failed
            log.warning("ML model unavailable: %s", e)
            _model = False
        return _model


def _bert_pipe():
    global _bert
    if _bert is not None:
        return _bert
    with _lock:
        if _bert is not None:
            return _bert
        if not settings.use_distilbert:
            _bert = False
            return _bert
        try:
            from transformers import pipeline  # heavy optional dependency
            _bert = pipeline("text-classification", model=settings.distilbert_model, truncation=True, max_length=256)
        except Exception as e:
            log.warning("DistilBERT unavailable: %s", e)
            _bert = False
    return _bert


def predict(subject: str, body: str) -> dict:
    """Return {'rf': {...}, 'distilbert': {...}, 'ml_score': 0-100 | None}."""
    text = f"{subject}\n{body}"[:6000]
    out = {"rf": {"status": "unavailable"}, "distilbert": {"status": "disabled"}, "ml_score": None}
    m = _train()
    probs = []
    if m:
        vec, rf = m
        p = float(rf.predict_proba(vec.transform([text]))[0][list(rf.classes_).index(1)])
        top = sorted(zip(vec.get_feature_names_out(), (rf.feature_importances_ * vec.transform([text]).toarray()[0])), key=lambda t: -t[1])[:5]
        out["rf"] = {"status": "ok", "phishing_probability": round(p, 3), "top_terms": [t for t, w in top if w > 0], "model": "TF-IDF(1-2gram) + RandomForest(200)"}
        probs.append(p)
    b = _bert_pipe()
    if b:
        try:
            r = b(text)[0]
            pb = float(r["score"]) if "phish" in r["label"].lower() or r["label"].upper() in ("LABEL_1", "SPAM", "NEGATIVE") else 1 - float(r["score"])
            out["distilbert"] = {"status": "ok", "phishing_probability": round(pb, 3), "label": r["label"], "model": settings.distilbert_model}
            probs.append(pb)
        except Exception as e:
            out["distilbert"] = {"status": "error", "message": type(e).__name__}
    elif settings.use_distilbert:
        out["distilbert"] = {"status": "unavailable", "message": "transformers/torch not installed or model could not be loaded"}
    if probs:
        out["ml_score"] = round(100 * sum(probs) / len(probs))
    return out


def ml_findings(pred: dict) -> list[dict]:
    """Convert a prediction into a (capped) explainable finding for the risk combiner."""
    s = pred.get("ml_score")
    if s is None or s < 60:
        return []
    w = min(20, round((s - 50) / 50 * 20))
    terms = ", ".join(pred["rf"].get("top_terms", [])) or "n/a"
    return [{"id": "ml_text_classifier", "title": "ML text classifier rates the content as phishing-like", "category": "language", "severity": "medium" if s < 85 else "high",
             "weight": w, "evidence": [f"phishing probability {s}% (top terms: {terms})"]}]
