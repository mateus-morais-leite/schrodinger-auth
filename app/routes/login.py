"""Authentication gateway routes deciding between Real and Mirror universes."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from app.auth import (
    clear_session_cookie,
    create_access_token,
    decode_access_token,
    set_session_cookie,
    verify_credentials,
)
from app.forensics import extract_client_ip
from app.proxy import extract_username_from_raw_body

router = APIRouter(tags=["auth"])


def _is_mirror_request(request: Request) -> bool:
    settings = request.app.state.settings
    raw_token = request.cookies.get(settings.cookie_name, "")
    payload = decode_access_token(raw_token, settings) if raw_token else None
    return bool(payload and payload.get("universe") == "mirror")


async def _extract_credentials(request: Request) -> tuple[str, str]:
    """Parse login credentials from either HTML form submission or JSON body."""
    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
        body = await request.json()
        return str(body.get("username", "")).strip(), str(body.get("password", ""))
    form = await request.form()
    return str(form.get("username", "")).strip(), str(form.get("password", ""))


@router.get("/")
async def root(request: Request):
    """Redirect root visitors to dashboard/login, or proxy to upstream when enabled."""
    proxy = request.app.state.proxy
    if proxy.enabled and not _is_mirror_request(request):
        return await proxy.forward(request)

    settings = request.app.state.settings
    raw_token = request.cookies.get(settings.cookie_name, "")
    if decode_access_token(raw_token, settings) is not None:
        return RedirectResponse(url="/dashboard", status_code=302)
    return RedirectResponse(url="/login", status_code=302)


@router.get("/login")
async def login_page(request: Request):
    """Render the corporate authentication portal or proxy upstream login page."""
    proxy = request.app.state.proxy
    if proxy.enabled:
        return await proxy.forward(request)

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": None},
    )


@router.post("/login")
async def login_submit(request: Request):
    """Authenticate user (standalone or upstream proxy) or silently divert into Mirror Universe."""
    settings = request.app.state.settings
    detector = request.app.state.detector
    forensics = request.app.state.forensics
    templates = request.app.state.templates
    proxy = request.app.state.proxy

    client_ip = extract_client_ip(request)
    user_agent = request.headers.get("user-agent", "")

    if proxy.enabled:
        raw_body = await request.body()
        username = extract_username_from_raw_body(
            request.headers.get("content-type", ""),
            raw_body,
        )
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
                    "proxy_mode": True,
                },
            )
            response = RedirectResponse(url="/dashboard", status_code=302)
            set_session_cookie(response, token, settings)
            return response

        upstream_resp = await proxy.forward(request, body_override=raw_body)
        if upstream_resp.status_code in {401, 403}:
            ip_failures, user_failures = detector.record_failed_attempt(
                ip=client_ip,
                username=username or "unknown",
            )
            forensics.log_event(
                event_type="LOGIN_FAILED",
                severity="WARNING",
                universe="pre-auth",
                request=request,
                username=username or "unknown",
                details={
                    "ip_failures": ip_failures,
                    "username_failures": user_failures,
                    "threshold": settings.max_failed_attempts,
                    "upstream_status": upstream_resp.status_code,
                    "proxy_mode": True,
                },
            )
        elif 200 <= upstream_resp.status_code < 400:
            detector.reset_ip(client_ip)
        return upstream_resp

    username, password = await _extract_credentials(request)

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
        set_session_cookie(response, token, settings)
        return response

    if credentials_valid:
        detector.reset_ip(client_ip)
        token, _ = create_access_token(
            username=username,
            universe="real",
            settings=settings,
        )
        response = RedirectResponse(url="/dashboard", status_code=302)
        set_session_cookie(response, token, settings)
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


@router.get("/logout")
async def logout(request: Request):
    """Terminate current browser session and clear JWT cookie, or forward to upstream."""
    proxy = request.app.state.proxy
    if proxy.enabled and not _is_mirror_request(request):
        return await proxy.forward(request)

    settings = request.app.state.settings
    response = RedirectResponse(url="/login", status_code=302)
    clear_session_cookie(response, settings)
    return response
