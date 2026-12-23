"""Blue Team SOC dashboard and JSON telemetry endpoint."""

from __future__ import annotations

import secrets
from dataclasses import asdict

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse

from app.forensics import extract_client_ip
from app.siem import format_cef_export, format_ecs_export, format_jsonl_export

router = APIRouter(tags=["blueteam"])

_LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}


def _authorize_blueteam(request: Request) -> None:
    """Enforce Blue Team token authentication or localhost-only restriction."""
    settings = request.app.state.settings
    provided_token = (
        request.headers.get("x-blueteam-token")
        or request.query_params.get("token")
        or ""
    )

    if settings.blueteam_token:
        if secrets.compare_digest(
            provided_token.encode("utf-8"),
            settings.blueteam_token.encode("utf-8"),
        ):
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acesso restrito ao Blue Team: token inválido ou ausente.",
        )

    if settings.blueteam_local_only:
        client_ip = extract_client_ip(request)
        if client_ip not in _LOCAL_HOSTS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Acesso restrito ao Blue Team: permitido apenas via interface local.",
            )


def _collect_telemetry(request: Request) -> dict:
    detector = request.app.state.detector
    forensics = request.app.state.forensics

    active_sessions = [asdict(s) for s in detector.store.list_active_mirror_sessions()]
    events = forensics.read_events(limit=150)

    canary_alerts = sum(1 for e in events if e.get("event_type") == "CANARY_TRIGGERED")
    trap_triggers = sum(1 for e in events if e.get("event_type") == "TRAP_ENDPOINT_TRIGGERED")
    captures_total = sum(1 for e in events if e.get("event_type") == "MIRROR_CAPTURED")
    failed_logins = sum(1 for e in events if e.get("event_type") == "LOGIN_FAILED")

    return {
        "state_backend": detector.store.backend_name,
        "tarpit_enabled": request.app.state.settings.tarpit_enabled,
        "alerts_enabled": request.app.state.settings.alerts_enabled,
        "active_sessions_count": len(active_sessions),
        "canary_alerts_count": canary_alerts,
        "trap_triggers_count": trap_triggers,
        "captures_total_count": captures_total,
        "failed_logins_count": failed_logins,
        "active_sessions": active_sessions,
        "events": events,
    }


@router.get("/blueteam", response_class=HTMLResponse)
async def blueteam_dashboard(request: Request) -> HTMLResponse:
    """Render the Blue Team Cyber Deception monitoring console."""
    _authorize_blueteam(request)
    templates = request.app.state.templates
    telemetry = _collect_telemetry(request)
    token_param = request.query_params.get("token", "")
    return templates.TemplateResponse(
        request=request,
        name="blueteam.html",
        context={"telemetry": telemetry, "token_param": token_param},
    )


@router.get("/blueteam/api/telemetry", response_class=JSONResponse)
async def blueteam_telemetry_api(request: Request) -> JSONResponse:
    """Return structured JSON telemetry for real-time SOC polling."""
    _authorize_blueteam(request)
    return JSONResponse(content=_collect_telemetry(request))


@router.get("/blueteam/api/export")
async def blueteam_export_siem(
    request: Request,
    format: str = Query(default="cef"),
    limit: int = Query(default=500, ge=1, le=5000),
) -> Response:
    """Export forensic logs in SIEM-ready CEF, Elastic ECS (NDJSON), or JSONL format."""
    _authorize_blueteam(request)
    events = request.app.state.forensics.read_events(limit=limit)
    fmt = format.strip().lower()

    if fmt == "cef":
        body = format_cef_export(events)
        media_type = "text/plain; charset=utf-8"
        filename = "schrodinger_forensics.cef"
    elif fmt == "ecs":
        body = format_ecs_export(events)
        media_type = "application/x-ndjson; charset=utf-8"
        filename = "schrodinger_forensics_ecs.ndjson"
    elif fmt == "jsonl":
        body = format_jsonl_export(events)
        media_type = "application/x-ndjson; charset=utf-8"
        filename = "schrodinger_forensics.jsonl"
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Formato inválido. Use 'cef', 'ecs' ou 'jsonl'.",
        )

    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )
