"""FastAPI application factory and Mirror Universe telemetry middleware."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates

from app import __version__
from app.auth import decode_access_token
from app.config import Settings, load_settings
from app.deception import DeceptionEngine
from app.detector import AnomalyDetector
from app.forensics import ForensicsLogger
from app.routes import blueteam, canary, dashboard, login
from app.state import StateStore, build_state_store

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

# Routes that already emit dedicated high-context mirror forensic events
_DEDICATED_FORENSIC_PREFIXES = ("/dashboard", "/canary/", "/login", "/blueteam", "/health")


def create_app(
    settings: Settings | None = None,
    state_store: StateStore | None = None,
) -> FastAPI:
    """Build and configure a Schrödinger-Auth FastAPI application instance."""
    resolved_settings = settings or load_settings()
    resolved_store = state_store or build_state_store(resolved_settings)

    application = FastAPI(
        title="Schrödinger-Auth Gateway",
        description="Active Cyber Deception Authentication Layer & Honeypot Router",
        version=__version__,
        docs_url=None,
        redoc_url=None,
    )

    application.state.settings = resolved_settings
    application.state.store = resolved_store
    application.state.detector = AnomalyDetector(settings=resolved_settings, store=resolved_store)
    application.state.deception = DeceptionEngine(settings=resolved_settings, store=resolved_store)
    application.state.forensics = ForensicsLogger(log_path=resolved_settings.forensics_log_path)
    application.state.templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @application.get("/health", tags=["infra"])
    async def healthcheck() -> JSONResponse:
        """Liveness and state-store readiness probe for Docker and orchestrators."""
        healthy = resolved_store.ping()
        payload = {
            "status": "ok" if healthy else "degraded",
            "version": application.version,
            "state_backend": resolved_store.backend_name,
        }
        return JSONResponse(
            content=payload,
            status_code=status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    @application.middleware("http")
    async def mirror_activity_middleware(request: Request, call_next):
        """Record arbitrary endpoint probing performed by active Mirror sessions."""
        path = request.url.path
        if not any(path == p or path.startswith(p) for p in _DEDICATED_FORENSIC_PREFIXES):
            raw_token = request.cookies.get(resolved_settings.cookie_name, "")
            if raw_token:
                payload = decode_access_token(raw_token, resolved_settings)
                if payload and payload.get("universe") == "mirror":
                    session_id = str(payload["session_id"])
                    application.state.detector.store.touch_mirror_session(session_id)
                    application.state.forensics.log_event(
                        event_type="MIRROR_ROUTE_PROBE",
                        severity="WARNING",
                        universe="mirror",
                        request=request,
                        username=str(payload.get("sub", "")),
                        session_id=session_id,
                        details={"probed_path": path},
                    )
        return await call_next(request)

    application.include_router(login.router)
    application.include_router(dashboard.router)
    application.include_router(canary.router)
    application.include_router(blueteam.router)

    return application


app = create_app()
