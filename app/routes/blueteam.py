"""Blue Team SOC dashboard and JSON telemetry endpoint."""

from __future__ import annotations

import secrets
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any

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
        "proxy_mode": request.app.state.proxy.enabled,
        "tarpit_enabled": request.app.state.settings.tarpit_enabled,
        "alerts_enabled": request.app.state.settings.alerts_enabled,
        "soar_enabled": request.app.state.settings.soar_enabled,
        "soar_dry_run": request.app.state.settings.soar_dry_run,
        "active_sessions_count": len(active_sessions),
        "canary_alerts_count": canary_alerts,
        "trap_triggers_count": trap_triggers,
        "captures_total_count": captures_total,
        "failed_logins_count": failed_logins,
        "active_sessions": active_sessions,
        "events": events,
    }


def compute_soc_metrics(
    events: list[dict[str, Any]],
    active_sessions: list[dict[str, Any]],
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate forensic events and active sessions into SOC dashboard metrics."""
    reference = now_utc or datetime.now(UTC)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    current_hour = reference.replace(minute=0, second=0, microsecond=0)

    hour_buckets: dict[str, int] = {}
    hour_labels: dict[str, str] = {}
    for offset in range(23, -1, -1):
        slot = current_hour - timedelta(hours=offset)
        key = slot.isoformat()
        hour_buckets[key] = 0
        hour_labels[key] = slot.strftime("%H:00")

    ip_counter: Counter[str] = Counter()
    event_counter: Counter[str] = Counter()
    tarpit_delays: list[float] = []

    for ev in events:
        ev_type = str(ev.get("event_type", "UNKNOWN"))
        event_counter[ev_type] += 1

        ip = str(ev.get("ip", "")).strip()
        if ip:
            ip_counter[ip] += 1

        details = ev.get("details")
        if isinstance(details, dict):
            delay = details.get("tarpit_delay_seconds")
            if isinstance(delay, (int, float)) and not isinstance(delay, bool):
                tarpit_delays.append(float(delay))

        raw_ts = str(ev.get("timestamp", ""))
        if raw_ts:
            try:
                parsed = datetime.fromisoformat(raw_ts)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                bucket_key = parsed.astimezone(UTC).replace(
                    minute=0, second=0, microsecond=0
                ).isoformat()
                if bucket_key in hour_buckets:
                    hour_buckets[bucket_key] += 1
            except ValueError:
                pass

    events_by_hour = [
        {"hour": hour_labels[k], "timestamp_hour": k, "count": count}
        for k, count in hour_buckets.items()
    ]
    top_offending_ips = [
        {"ip": ip, "count": count} for ip, count in ip_counter.most_common(10)
    ]
    event_type_distribution = dict(event_counter.most_common())
    avg_delay = round(sum(tarpit_delays) / len(tarpit_delays), 4) if tarpit_delays else 0.0

    return {
        "events_by_hour": events_by_hour,
        "top_offending_ips": top_offending_ips,
        "event_type_distribution": event_type_distribution,
        "active_sessions_count": len(active_sessions),
        "average_tarpit_delay_seconds": avg_delay,
        "total_events_analyzed": len(events),
    }


def _collect_metrics(request: Request) -> dict[str, Any]:
    detector = request.app.state.detector
    forensics = request.app.state.forensics
    active_sessions = [asdict(s) for s in detector.store.list_active_mirror_sessions()]
    events = forensics.read_events(limit=2000)
    return compute_soc_metrics(events=events, active_sessions=active_sessions)


@router.get("/blueteam", response_class=HTMLResponse)
async def blueteam_dashboard(request: Request) -> HTMLResponse:
    """Render the Blue Team Cyber Deception monitoring console."""
    _authorize_blueteam(request)
    templates = request.app.state.templates
    telemetry = _collect_telemetry(request)
    metrics = _collect_metrics(request)
    token_param = request.query_params.get("token", "")
    return templates.TemplateResponse(
        request=request,
        name="blueteam.html",
        context={
            "telemetry": telemetry,
            "metrics": metrics,
            "token_param": token_param,
        },
    )


@router.get("/blueteam/api/metrics", response_class=JSONResponse)
async def blueteam_metrics_api(request: Request) -> JSONResponse:
    """Return aggregated SOC analytics and 24-hour time-series metrics."""
    _authorize_blueteam(request)
    return JSONResponse(content=_collect_metrics(request))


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
