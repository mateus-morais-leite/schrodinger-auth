"""FastAPI application factory and Mirror Universe telemetry middleware."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates

from app.auth import decode_access_token
from app.config import Settings, load_settings
from app.deception import DeceptionEngine
from app.detector import AnomalyDetector
from app.forensics import ForensicsLogger
from app.routes import blueteam, canary, dashboard, login

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

# Routes that already emit dedicated high-context mirror forensic events
_DEDICATED_FORENSIC_PREFIXES = ("/dashboard", "/canary/", "/login", "/blueteam")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure a Schrödinger-Auth FastAPI application instance."""
    resolved_settings = settings or load_settings()

    application = FastAPI(
        title="Schrödinger-Auth Gateway",
        description="Active Cyber Deception Authentication Layer & Honeypot Router",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
    )

    application.state.settings = resolved_settings
    application.state.detector = AnomalyDetector(settings=resolved_settings)
    application.state.deception = DeceptionEngine(settings=resolved_settings)
    application.state.forensics = ForensicsLogger(log_path=resolved_settings.forensics_log_path)
    application.state.templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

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
