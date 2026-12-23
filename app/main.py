"""FastAPI application factory and Mirror Universe telemetry middleware."""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates

from app import __version__
from app.alerts import AlertDispatcher
from app.auth import decode_access_token
from app.config import Settings, load_settings
from app.deception import DeceptionEngine
from app.detector import AnomalyDetector
from app.forensics import ForensicsLogger
from app.proxy import UpstreamProxy
from app.routes import blueteam, canary, dashboard, login, traps
from app.soar import SoarResponder
from app.state import StateStore, build_state_store
from app.tarpit import apply_tarpit

logger = logging.getLogger("schrodinger.gateway")

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

# Baseline HTTP security headers enforced across every response (CSP is compatible with inline SVG charts)
_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'none'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    ),
}

# Routes that already emit dedicated high-context mirror forensic events
_DEDICATED_FORENSIC_PREFIXES = (
    "/dashboard",
    "/canary/",
    "/login",
    "/logout",
    "/blueteam",
    "/health",
    "/.env",
    "/.git/config",
    "/api/v1/export",
    "/api/v1/secrets",
)

# Routes exempt from progressive tarpit delays
_TARPIT_EXEMPT_PREFIXES = ("/login", "/logout", "/blueteam", "/health")


def create_app(
    settings: Settings | None = None,
    state_store: StateStore | None = None,
    alert_dispatcher: AlertDispatcher | None = None,
    upstream_proxy: UpstreamProxy | None = None,
    soar_responder: SoarResponder | None = None,
) -> FastAPI:
    """Build and configure a Schrödinger-Auth FastAPI application instance."""
    resolved_settings = settings or load_settings()
    resolved_store = state_store or build_state_store(resolved_settings)
    resolved_alerts = alert_dispatcher or AlertDispatcher(settings=resolved_settings)
    resolved_proxy = upstream_proxy or UpstreamProxy(settings=resolved_settings)
    resolved_soar = soar_responder or SoarResponder(settings=resolved_settings)

    def _on_forensic_event(record: dict) -> None:
        resolved_alerts.dispatch_background(record)
        resolved_soar.respond_background(record)

    application = FastAPI(
        title="Schrödinger-Auth Gateway",
        description="Active Cyber Deception Authentication Layer & Honeypot Router",
        version=__version__,
        docs_url=None,
        redoc_url=None,
    )

    application.state.settings = resolved_settings
    application.state.store = resolved_store
    application.state.alerts = resolved_alerts
    application.state.proxy = resolved_proxy
    application.state.soar = resolved_soar
    application.state.detector = AnomalyDetector(settings=resolved_settings, store=resolved_store)
    application.state.deception = DeceptionEngine(settings=resolved_settings, store=resolved_store)
    application.state.forensics = ForensicsLogger(
        log_path=resolved_settings.forensics_log_path,
        on_event=_on_forensic_event,
    )
    application.state.templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        """Prevent stack trace or secret leakage on unexpected server errors."""
        logger.error("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
        return JSONResponse(
            content={"detail": "Internal server error"},
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            headers=_SECURITY_HEADERS,
        )

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        """Attach defensive security headers to every HTTP response."""
        response = await call_next(request)
        for header_name, header_value in _SECURITY_HEADERS.items():
            response.headers.setdefault(header_name, header_value)
        return response

    @application.get("/health", tags=["infra"])
    async def healthcheck() -> JSONResponse:
        """Liveness and state-store readiness probe for Docker and orchestrators."""
        healthy = resolved_store.ping()
        payload = {
            "status": "ok" if healthy else "degraded",
            "version": application.version,
            "mode": "proxy" if resolved_proxy.enabled else "standalone",
            "state_backend": resolved_store.backend_name,
            "soar_enabled": resolved_settings.soar_enabled,
            "soar_dry_run": resolved_settings.soar_dry_run,
        }
        return JSONResponse(
            content=payload,
            status_code=status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    @application.middleware("http")
    async def mirror_activity_middleware(request: Request, call_next):
        """Apply progressive tarpit and record arbitrary probing for Mirror sessions."""
        path = request.url.path
        if not any(path == p or path.startswith(p) for p in _TARPIT_EXEMPT_PREFIXES):
            raw_token = request.cookies.get(resolved_settings.cookie_name, "")
            if raw_token:
                payload = decode_access_token(raw_token, resolved_settings)
                if payload and payload.get("universe") == "mirror":
                    session_id = str(payload["session_id"])
                    session = resolved_store.get_mirror_session(session_id)
                    next_action = (session.actions_count + 1) if session is not None else 1
                    delay = await apply_tarpit(next_action, resolved_settings)
                    request.state.tarpit_delay_seconds = delay

                    if not any(path == p or path.startswith(p) for p in _DEDICATED_FORENSIC_PREFIXES):
                        resolved_store.touch_mirror_session(session_id)
                        application.state.forensics.log_event(
                            event_type="MIRROR_ROUTE_PROBE",
                            severity="WARNING",
                            universe="mirror",
                            request=request,
                            username=str(payload.get("sub", "")),
                            session_id=session_id,
                            details={
                                "probed_path": path,
                                "tarpit_delay_seconds": delay,
                            },
                        )
        return await call_next(request)

    application.include_router(login.router)
    application.include_router(dashboard.router)
    application.include_router(canary.router)
    application.include_router(traps.router)
    application.include_router(blueteam.router)

    if resolved_proxy.enabled:

        @application.api_route(
            "/{full_path:path}",
            methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
            include_in_schema=False,
        )
        async def upstream_catch_all(full_path: str, request: Request):
            """Forward unmatched non-mirror requests to UPSTREAM_URL when proxy mode is enabled."""
            raw_token = request.cookies.get(resolved_settings.cookie_name, "")
            if raw_token:
                payload = decode_access_token(raw_token, resolved_settings)
                if payload and payload.get("universe") == "mirror":
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")

            return await resolved_proxy.forward(request)

    return application


app = create_app()
