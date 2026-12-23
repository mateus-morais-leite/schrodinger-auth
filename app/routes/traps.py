"""Extra cyber deception trap endpoints (/.env, /.git/config, /api/v1/export, /api/v1/secrets)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from app.auth import decode_access_token
from app.forensics import extract_client_ip
from app.routes.dashboard import extract_token_from_request

router = APIRouter(tags=["traps"])


def _inspect_caller(request: Request) -> tuple[str, str | None, str | None]:
    """Return (universe, session_id, username) for the incoming request."""
    settings = request.app.state.settings
    raw_jwt = extract_token_from_request(request)
    if not raw_jwt:
        return "pre-auth", None, None
    payload = decode_access_token(raw_jwt, settings)
    if payload is None:
        return "pre-auth", None, None
    universe = str(payload.get("universe", "pre-auth"))
    session_id = str(payload["session_id"]) if payload.get("session_id") else None
    username = str(payload.get("sub", "")) or None
    return universe, session_id, username


def _log_trap(
    request: Request,
    trap_name: str,
    universe: str,
    session_id: str | None,
    username: str | None,
    severity: str = "HIGH",
    extra: dict | None = None,
) -> None:
    detector = request.app.state.detector
    forensics = request.app.state.forensics
    if universe == "mirror" and session_id:
        detector.store.touch_mirror_session(session_id)

    details: dict = {"trap_name": trap_name}
    tarpit_delay = getattr(request.state, "tarpit_delay_seconds", None)
    if tarpit_delay is not None:
        details["tarpit_delay_seconds"] = tarpit_delay
    if extra:
        details.update(extra)

    forensics.log_event(
        event_type="TRAP_ENDPOINT_TRIGGERED",
        severity=severity,
        universe=universe,
        request=request,
        username=username,
        session_id=session_id,
        details=details,
    )


@router.get("/.env")
@router.get("/.env.production")
async def trap_dotenv(request: Request) -> Response:
    """Serve a deterministic synthetic .env decoy with embedded Canary Token."""
    universe, session_id, username = _inspect_caller(request)
    if universe == "real":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")

    client_ip = extract_client_ip(request)
    seed_key = session_id or f"anon:{client_ip}"
    content, canary_id = request.app.state.deception.build_dotenv_lure(
        seed_key=seed_key,
        username=username or "unauthenticated_scanner",
    )
    _log_trap(
        request=request,
        trap_name="dotenv_leak",
        universe=universe,
        session_id=session_id,
        username=username,
        extra={"embedded_canary_id": canary_id},
    )
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/.git/config")
async def trap_git_config(request: Request) -> Response:
    """Serve a deterministic synthetic .git/config decoy with embedded Canary Token."""
    universe, session_id, username = _inspect_caller(request)
    if universe == "real":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")

    client_ip = extract_client_ip(request)
    seed_key = session_id or f"anon:{client_ip}"
    content, canary_id = request.app.state.deception.build_git_config_lure(
        seed_key=seed_key,
        username=username or "unauthenticated_scanner",
    )
    _log_trap(
        request=request,
        trap_name="git_config_leak",
        universe=universe,
        session_id=session_id,
        username=username,
        extra={"embedded_canary_id": canary_id},
    )
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/api/v1/export")
async def trap_api_export(request: Request, format: str = "json") -> Response:
    """Serve synthetic data export to Mirror sessions or offensive scanners."""
    universe, session_id, username = _inspect_caller(request)
    if universe == "real":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Exportação direta via API desabilitada por política de compliance.",
        )

    detector = request.app.state.detector
    user_agent = request.headers.get("user-agent", "")
    is_suspicious_ua = detector.match_suspicious_user_agent(user_agent) is not None

    if universe != "mirror" and not is_suspicious_ua:
        _log_trap(
            request=request,
            trap_name="api_export_probe",
            universe="pre-auth",
            session_id=None,
            username=None,
            severity="WARNING",
            extra={"format": format, "served_decoy": False},
        )
        return JSONResponse(
            content={"detail": "Authentication required"},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    client_ip = extract_client_ip(request)
    seed_key = session_id or f"anon:{client_ip}"
    payload, canary_id = request.app.state.deception.build_api_export_lure(
        seed_key=seed_key,
        username=username or "api_scanner",
        fmt=format,
    )
    _log_trap(
        request=request,
        trap_name="api_export_decoy",
        universe=universe,
        session_id=session_id,
        username=username,
        extra={"format": format, "served_decoy": True, "embedded_canary_id": canary_id},
    )

    if isinstance(payload, str):
        return Response(
            content=payload,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="export_finops_2026.csv"',
                "Cache-Control": "no-store",
            },
        )
    return JSONResponse(content=payload, headers={"Cache-Control": "no-store"})


@router.get("/api/v1/secrets")
async def trap_api_secrets(request: Request) -> JSONResponse:
    """Serve synthetic Vault secrets dump to Mirror sessions or offensive scanners."""
    universe, session_id, username = _inspect_caller(request)
    if universe == "real":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Leitura direta de segredos bloqueada por política IAM.",
        )

    detector = request.app.state.detector
    user_agent = request.headers.get("user-agent", "")
    is_suspicious_ua = detector.match_suspicious_user_agent(user_agent) is not None

    if universe != "mirror" and not is_suspicious_ua:
        _log_trap(
            request=request,
            trap_name="api_secrets_probe",
            universe="pre-auth",
            session_id=None,
            username=None,
            severity="WARNING",
            extra={"served_decoy": False},
        )
        return JSONResponse(
            content={"detail": "Authentication required"},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    client_ip = extract_client_ip(request)
    seed_key = session_id or f"anon:{client_ip}"
    payload, canary_id = request.app.state.deception.build_api_secrets_lure(
        seed_key=seed_key,
        username=username or "api_scanner",
    )
    _log_trap(
        request=request,
        trap_name="api_secrets_decoy",
        universe=universe,
        session_id=session_id,
        username=username,
        extra={"served_decoy": True, "embedded_canary_id": canary_id},
    )
    return JSONResponse(content=payload, headers={"Cache-Control": "no-store"})
