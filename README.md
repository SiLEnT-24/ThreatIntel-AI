# ThreatIntel AI

AI-powered email threat detection, forensic analysis, threat-intelligence correlation, IP geolocation and evidence management.
Built for **SIH Problem Statement 26106** (AICTE · Cyber Security Cell).

**Stack (see Figure 6.1 mapping below):** React + Vite + TypeScript + Tailwind + Recharts + Leaflet + ArcGIS basemap · FastAPI + Pydantic · MongoDB · OpenRouter · VirusTotal / AbuseIPDB / Google Safe Browsing / IP-API · JWT + bcrypt · ReportLab.

## Folder structure
```
threatintel-ai/
├── backend/
│   ├── app/
│   │   ├── main.py, config.py, db.py, security.py, schemas.py, seed.py
│   │   ├── routers/   auth · email · threat (+attachment, geolocation) · cases (investigations, evidence, AI, reports, geo overview) · dashboard (+admin)
│   │   └── services/  email_parser · forensics · detector · iocs · intel · geo · ai · evidence · report · pipeline · net
│   ├── sample_data/   3 safe demo .eml files
│   ├── tests/         test_core.py (unit) · test_api.py (integration)
│   ├── requirements.txt · requirements-dev.txt · .env.example
├── frontend/          Vite + React + TS app (src/pages, src/components, src/lib)
└── render.yaml        Render blueprint for the backend
```

## Local development
Prerequisites: Python 3.11+, Node 18+, MongoDB (local or Atlas).

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env        # set JWT_SECRET and (optionally) API keys
uvicorn app.main:app --reload --port 8000               # docs: http://localhost:8000/docs

# Frontend (new terminal)
cd frontend
npm install
cp .env.example .env        # VITE_API_URL=http://localhost:8000
npm run dev                 # http://localhost:5173
```
No MongoDB handy? Set `USE_MOCK_DB=true` and `pip install -r requirements-dev.txt` for an in-memory database.

**First user:** the first account registered becomes the administrator. Optional demo data:
`python -m app.seed` (creates admin/analyst/user demo accounts, prints a random password, analyses the 3 samples).

## API keys (all optional, all free tier)
| Service | Variable | Without it |
|---|---|---|
| VirusTotal | `VIRUSTOTAL_API_KEY` | URL/domain/hash checks marked **not configured** |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | IP reputation marked **not configured** |
| Google Safe Browsing | `GOOGLE_SAFE_BROWSING_API_KEY` | URL threat match marked **not configured** |
| Alchemy NFT API | `ALCHEMY_API_KEY` | NFT contract metadata lookup unavailable |
| OpenRouter | `OPENROUTER_API_KEY` | Investigation Q&A has a deterministic fallback; general Q&A requires this key |

Set `OPENROUTER_MODEL` to select an OpenRouter model (default: `openai/gpt-4o-mini`). Configure `OPENROUTER_API_KEY` in `backend/.env` for local development or your backend hosting provider for deployment. Keep the key server-side; never add it to frontend environment variables.
| IP-API | none | — |

The whole demo workflow works with zero keys; unavailable checks are labelled, never faked.

## Demo workflow (SIH)
1. Register → log in. 2. **Email Analyzer → Safe demonstration dataset** (or upload an .eml).
3. Open the investigation: verdict, explainable findings, SPF/DKIM/DMARC, delivery path, timeline.
4. *Indicators* tab (threat intel) and *Geolocation* tab (map). 5. Ask general cybersecurity questions or open *Investigation Q&A* for case-grounded answers and AI summary. 6. *Evidence → Verify integrity*.
7. *PDF report*. 8. *History*.
Tamper check: change a stored field in MongoDB (e.g. `detection.risk_score`) and press **Verify integrity** → `TAMPERING_DETECTED`.

## How detection works
Rules produce findings, each with weight + evidence → rule score (0–100). Verified threat-intel hits add to the score (capped). Verdict:
`MALICIOUS` (≥70 or a verified malicious indicator) · `SUSPICIOUS` (≥35) · `SAFE` (<20 **and** at least one auth PASS, no FAIL) · otherwise `INCONCLUSIVE`.
Missing evidence is never treated as proof of safety. Unavailable intel never changes a score.

## Evidence ledger
SHA-256 of the original email; every event (collected, analysed, lookups, AI summary, status, notes, verification, report) embeds the previous event hash.
This is a **tamper-evident hash chain**, not a decentralised blockchain. Deleting an investigation is a soft delete so the ledger is preserved.

## Security notes
bcrypt + JWT, role checks (admin/analyst/user; users see only their cases), rate limiting, CORS allow-list, security headers, upload size/type limits,
files parsed in memory and never executed, URLs never fetched (SSRF-safe validation), whitelisted sample names (no path traversal), secrets only in env, audit log.
Note: JWT is kept in `localStorage` for simplicity; for production consider httpOnly cookies and a persistent/shared rate limiter (e.g. Redis).

## Tests
```bash
cd backend && pip install -r requirements-dev.txt && pytest
```
Covers: normal, phishing, spoofed, suspicious URL/domain/IP, private IP, suspicious attachment, malformed/missing headers, unavailable and quota-limited APIs, invalid login, expired token, evidence tampering.

## Deployment
- **Database:** MongoDB Atlas free cluster → copy the connection string to `MONGODB_URI`.
- **Backend (Render):** New Web Service from `backend/` (or use `render.yaml`). Build `pip install -r requirements.txt`, start `uvicorn app.main:app --host 0.0.0.0 --port $PORT`. Set env vars from `.env.example`; set `FRONTEND_ORIGINS` to your Vercel URL.
- **Frontend (Vercel):** import `frontend/`, framework Vite, env `VITE_API_URL=https://<your-render-app>.onrender.com`. `vercel.json` handles SPA routing.

## API summary
Auth `POST /api/auth/register|login`, `GET|PATCH /api/auth/profile` · Email `POST /api/email/analyze|upload|header-analysis`, `GET/POST /api/email/samples` ·
Threat `POST /api/threat/url-check|ip-check|domain-check|hash-check`, `GET /api/threat/nft-contract-metadata?contract_address=0x...`, `POST /api/attachment/analyze`, `GET /api/geolocation/{ip}` ·
AI `POST /api/ai/chat` (general questions), `POST /api/ai/investigate` (investigation Q&A and summaries) · Cases `GET /api/investigations`, `GET|DELETE /api/investigations/{id}`, `PATCH .../status`, `POST .../notes` ·
Evidence `GET /api/evidence/{id}`, `POST /api/evidence/verify` · Reports `GET /api/reports/{id}/pdf` · `GET /api/dashboard/stats` · Admin `/api/admin/users|audit-logs|health`.
Interactive docs at `/docs`.

## Architecture mapping (Figure 6.1)
| Layer / box | Implementation |
|---|---|
| Presentation: risk meter, reasons, Leaflet map, evidence verification, PDF download | `frontend/src/components/Widgets.tsx`, `pages/Core.tsx` |
| Application: login & cases, email parser (.eml / .mbox), risk-score combiner, report generator | `routers/*`, `services/email_parser.py`, `services/detector.py::finalize`, `services/report.py` (ReportLab) |
| Module 1 - AI threat detection | rules + URL checks + SPF/DKIM/DMARC (`detector.py`, `forensics.py`) **+ TF-IDF/Random Forest (`ml.py`) + optional DistilBERT (`USE_DISTILBERT=true`)** |
| Module 2 - Geolocation | Received-header IP extraction (`forensics.py`) + GeoLite2 offline DB (`GEOLITE2_DB_PATH`) with IP-API fallback (`geo.py`) |
| Module 3 - Forensic evidence | SHA-256, case ID, timestamps, hash-chain verify (`evidence.py`) + optional Solidity anchor (`contracts/EvidenceRegistry.sol`, `chain_anchor.py`) |
| Data layer | **MongoDB** (cases, results, evidence ledger, uploaded emails stored in `evidence_files`), GeoLite2 `.mmdb`, blockchain test network |

The ML classifier is trained from a small seed corpus (`ml_corpus.py`); replace it with a real labelled dataset before claiming accuracy figures.
