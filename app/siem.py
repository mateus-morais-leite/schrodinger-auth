"""SIEM log exporters converting forensic events into CEF, Elastic ECS (NDJSON), and JSONL."""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from app import __version__

_CEF_SEVERITY_MAP: dict[str, int] = {
    "INFO": 2,
    "WARNING": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}

_EVENT_DISPLAY_NAMES: dict[str, str] = {
    "LOGIN_FAILED": "Failed Authentication Attempt",
    "MIRROR_CAPTURED": "Attacker Diverted to Mirror Universe",
    "MIRROR_DASHBOARD_ACCESS": "Mirror Universe Dashboard Access",
    "MIRROR_ROUTE_PROBE": "Mirror Universe Arbitrary Route Probe",
    "TRAP_ENDPOINT_TRIGGERED": "Deception Trap Endpoint Triggered",
    "CANARY_TRIGGERED": "Canary Token Exfiltration Triggered",
}


def escape_cef_header(value: Any) -> str:
    """Escape backslashes, pipes, and control newlines for CEF header fields."""
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ")
    text = text.replace("\\", "\\\\").replace("|", "\\|")
    return text


def escape_cef_extension(value: Any) -> str:
    """Escape backslashes, equals signs, and newlines for CEF extension values."""
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ")
    text = text.replace("\\", "\\\\").replace("=", "\\=")
    return text


def _iso_to_epoch_ms(timestamp_str: str) -> int | None:
    if not timestamp_str:
        return None
    try:
        dt = datetime.fromisoformat(timestamp_str)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def event_to_cef(event: dict[str, Any], version: str | None = None) -> str:
    """Serialize a single forensic record into ArcSight CEF:0 format."""
    resolved_version = version or __version__
    event_type = str(event.get("event_type", "UNKNOWN_EVENT"))
    severity_label = str(event.get("severity", "INFO")).upper()
    cef_severity = _CEF_SEVERITY_MAP.get(severity_label, 3)
    display_name = _EVENT_DISPLAY_NAMES.get(event_type, event_type)

    header = "|".join(
        [
            "CEF:0",
            "SchrodingerAuth",
            "DeceptionGateway",
            escape_cef_header(resolved_version),
            escape_cef_header(event_type),
            escape_cef_header(display_name),
            str(cef_severity),
        ]
    )

    extensions: list[str] = []
    epoch_ms = _iso_to_epoch_ms(str(event.get("timestamp", "")))
    if epoch_ms is not None:
        extensions.append(f"rt={epoch_ms}")

    if event.get("ip"):
        extensions.append(f"src={escape_cef_extension(event['ip'])}")
    if event.get("username"):
        extensions.append(f"suser={escape_cef_extension(event['username'])}")
    if event.get("path"):
        extensions.append(f"request={escape_cef_extension(event['path'])}")
    if event.get("method"):
        extensions.append(f"requestMethod={escape_cef_extension(event['method'])}")
    if event.get("user_agent"):
        extensions.append(f"requestClientApplication={escape_cef_extension(event['user_agent'])}")
    if event.get("universe"):
        extensions.append(f"cs1={escape_cef_extension(event['universe'])}")
        extensions.append("cs1Label=Universe")
    if event.get("session_id"):
        extensions.append(f"cs2={escape_cef_extension(event['session_id'])}")
        extensions.append("cs2Label=SessionID")

    details = event.get("details")
    if details:
        compact = json.dumps(details, ensure_ascii=False, sort_keys=True)
        extensions.append(f"msg={escape_cef_extension(compact)}")

    return f"{header}|{' '.join(extensions)}"


def event_to_ecs(event: dict[str, Any], version: str | None = None) -> dict[str, Any]:
    """Convert a single forensic record into an Elastic Common Schema (ECS) document."""
    resolved_version = version or __version__
    severity_label = str(event.get("severity", "INFO")).upper()
    severity_num = _CEF_SEVERITY_MAP.get(severity_label, 3)
    event_type = str(event.get("event_type", "UNKNOWN_EVENT"))
    is_alert = severity_label in {"HIGH", "CRITICAL"}

    doc: dict[str, Any] = {
        "@timestamp": event.get("timestamp", ""),
        "ecs": {"version": "8.11.0"},
        "event": {
            "id": event.get("event_id", ""),
            "kind": "alert" if is_alert else "event",
            "category": ["authentication", "intrusion_detection"],
            "type": ["indicator"] if is_alert else ["info"],
            "action": event_type,
            "severity": severity_num,
        },
        "source": {
            "ip": event.get("ip", "unknown"),
        },
        "user_agent": {
            "original": event.get("user_agent", ""),
        },
        "url": {
            "path": event.get("path", ""),
        },
        "http": {
            "request": {
                "method": event.get("method", ""),
            }
        },
        "service": {
            "name": "schrodinger-auth",
            "version": resolved_version,
        },
        "schrodinger": {
            "universe": event.get("universe", "unknown"),
            "session_id": event.get("session_id"),
            "severity_label": severity_label,
            "details": event.get("details") or {},
        },
    }

    if event.get("username"):
        doc["user"] = {"name": str(event["username"])}

    return doc


def format_cef_export(events: Iterable[dict[str, Any]], version: str | None = None) -> str:
    """Format an iterable of forensic events as newline-delimited CEF."""
    lines = [event_to_cef(ev, version=version) for ev in events]
    return ("\n".join(lines) + "\n") if lines else ""


def format_ecs_export(events: Iterable[dict[str, Any]], version: str | None = None) -> str:
    """Format an iterable of forensic events as Elastic ECS NDJSON."""
    lines = [json.dumps(event_to_ecs(ev, version=version), ensure_ascii=False) for ev in events]
    return ("\n".join(lines) + "\n") if lines else ""


def format_jsonl_export(events: Iterable[dict[str, Any]]) -> str:
    """Format an iterable of raw forensic events as JSONL."""
    lines = [json.dumps(ev, ensure_ascii=False) for ev in events]
    return ("\n".join(lines) + "\n") if lines else ""
