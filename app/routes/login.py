"""Authentication gateway routes deciding between Real and Mirror universes."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.auth import create_access_token, decode_access_token, verify_credentials
from app.forensics import extract_client_ip

router = APIRouter(tags=["auth"])


async def _extract_credentials(request: Request) -> tuple[str, str]:
    """Parse login credentials from either HTML form submission or JSON body."""
    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
        body = await request.json()
        return str(body.get("username", "")).strip(), str(body.get("password", ""))
    form = await request.form()
    return str(form.get("username", "")).strip(), str(form.get("password", ""))


@router.get("/", response_class=RedirectResponse)
async def root(request: Request) -> RedirectResponse:
    """Redirect root visitors to dashboard if authenticated, else to login."""
    settings = request.app.state.settings
    raw_token = request.cookies.get(settings.cookie_name, "")
    if decode_access_token(raw_token, settings) is not None:
        return RedirectResponse(url="/dashboard", status_code=302)
    return RedirectResponse(url="/login", status_code=302)


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request) -> HTMLResponse:
    """Render the corporate authentication portal."""
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": None},
    )


@router.post("/login")
async def login_submit(request: Request):
    """Authenticate user or silently divert attacker into the Mirror Universe."""
    settings = request.app.state.settings
    detector = request.app.state.detector
    forensics = request.app.state.forensics
    templates = request.app.state.templates

    username, password = await _extract_credentials(request)
    client_ip = extract_client_ip(request)
    user_agent = request.headers.get("user-agent", "")

    # Always run constant-time credential verification to avoid timing side-channels
    credentials_valid = verify_credentials(username or "_", password, settings)
    decision = detector.evaluate_pre_auth(ip=client_ip, username=username, user_agent=user_agent)

    if decision.activate_mirror:
        token, session_id = create_access_token(
            username=username or "anonymous",
            universe="mirror",
            settings=settings,
        )
        assert session_id is not None
        detector.create_mirror_session(
            session_id=session_id,
            ip=client_ip,
            username=username or "anonymous",
            user_agent=user_agent,
            capture_reason=decision.reason or "anomaly_detected",
        )
        forensics.log_event(
            event_type="MIRROR_CAPTURED",
            severity="HIGH",
            universe="mirror",
            request=request,
            username=username or "anonymous",
            session_id=session_id,
            details={
                "capture_reason": decision.reason,
                "prior_ip_failures": decision.ip_failures,
                "prior_username_failures": decision.username_failures,
                "password_length": len(password),
            },
        )
        response = RedirectResponse(url="/dashboard", status_code=302)
        response.set_cookie(
            key=settings.cookie_name,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=settings.jwt_ttl_seconds,
            path="/",
        )
        return response

    if credentials_valid:
        detector.reset_ip(client_ip)
        token, _ = create_access_token(
            username=username,
            universe="real",
            settings=settings,
        )
        response = RedirectResponse(url="/dashboard", status_code=302)
        response.set_cookie(
            key=settings.cookie_name,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=settings.jwt_ttl_seconds,
            path="/",
        )
        return response

    ip_failures, user_failures = detector.record_failed_attempt(ip=client_ip, username=username)
    forensics.log_event(
        event_type="LOGIN_FAILED",
        severity="WARNING",
        universe="pre-auth",
        request=request,
        username=username,
        details={
            "ip_failures": ip_failures,
            "username_failures": user_failures,
            "threshold": settings.max_failed_attempts,
        },
    )
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": "Credenciais inválidas. Verifique seu usuário e senha."},
        status_code=401,
    )


@router.get("/logout", response_class=RedirectResponse)
async def logout(request: Request) -> RedirectResponse:
    """Terminate current browser session and clear JWT cookie."""
    settings = request.app.state.settings
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie(key=settings.cookie_name, path="/")
    return response
