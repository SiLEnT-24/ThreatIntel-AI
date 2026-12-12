import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from .config import settings
from .db import init_db
from .routers import auth, email, threat, cases, dashboard

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("threatintel")


@asynccontextmanager
async def lifespan(app):
    if settings.jwt_secret_generated:
        log.warning("JWT_SECRET not set: using a random secret (sessions reset on restart). Set it in .env for production.")
    await init_db()
    yield


app = FastAPI(title="ThreatIntel AI API", version="1.0.0", lifespan=lifespan,
              description="AI-powered email threat detection, forensics, threat intelligence and evidence management.")
app.add_middleware(CORSMiddleware, allow_origins=settings.origins, allow_credentials=False, allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                       "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
                       "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'" if not request.url.path.startswith(("/docs", "/redoc", "/openapi")) else "frame-ancestors 'none'"})
    return resp


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unhandled error on %s", request.url.path)  # details stay in server logs only
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


for r in (auth.router, email.router, threat.router, cases.router, dashboard.router):
    app.include_router(r)


@app.get("/", include_in_schema=False)
async def root():
    return {"service": settings.app_name, "status": "ok", "docs": "/docs", "health": "/api/health"}


@app.get("/api/health")
async def root_health():
    return {"status": "ok", "service": settings.app_name}
