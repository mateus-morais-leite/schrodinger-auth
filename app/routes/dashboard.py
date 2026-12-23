"""Unified dashboard route serving Real or Mirror data based on JWT universe."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from app.auth import decode_access_token

router = APIRouter(tags=["dashboard"])


def extract_token_from_request(request: Request) -> str:
    """Read JWT from HttpOnly session cookie or Bearer Authorization header."""
    settings = request.app.state.settings
    cookie_token = request.cookies.get(settings.cookie_name)
    if cookie_token:
        return cookie_token
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return ""


@router.get("/dashboard")
async def dashboard_view(request: Request):
    """Render administrative console with either genuine or synthetic data."""
    settings = request.app.state.settings
    deception = request.app.state.deception
    detector = request.app.state.detector
    forensics = request.app.state.forensics
    templates = request.app.state.templates

    token = extract_token_from_request(request)
    payload = decode_access_token(token, settings)
    proxy = request.app.state.proxy

    if proxy.enabled and not (payload and payload.get("universe") == "mirror"):
        return await proxy.forward(request)

    if payload is None:
        return RedirectResponse(url="/login", status_code=302)

    username = str(payload["sub"])
    universe = payload["universe"]

    if universe == "mirror":
        session_id = str(payload["session_id"])
        detector.store.touch_mirror_session(session_id)
        forensics.log_event(
            event_type="MIRROR_DASHBOARD_ACCESS",
            severity="INFO",
            universe="mirror",
            request=request,
            username=username,
            session_id=session_id,
            details={"view": "admin_dashboard"},
        )
        dashboard_data = deception.build_mirror_dashboard(username=username, session_id=session_id)
    else:
        dashboard_data = deception.build_real_dashboard(username=username)

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"data": dashboard_data},
    )
