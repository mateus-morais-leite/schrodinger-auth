"""Structured JSONL forensic telemetry logger for Mirror Universe monitoring."""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from fastapi import Request

logger = logging.getLogger("schrodinger.forensics")

Severity = Literal["INFO", "WARNING", "HIGH", "CRITICAL"]

_SENSITIVE_HEADERS = {"cookie", "authorization", "x-blueteam-token"}
_SENSITIVE_QUERY_PARAMS = {"token", "password", "secret", "api_key", "access_token"}


def _strip_crlf(value: str) -> str:
    """Strip CR/LF characters to prevent log-injection inside structured logs."""
    return value.replace("\r", " ").replace("\n", " ")


def extract_client_ip(request: Request) -> str:
    """Resolve client IP from X-Forwarded-For (first hop) or socket peer."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return _strip_crlf(forwarded.split(",")[0].strip())
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def sanitize_headers(request: Request) -> dict[str, str]:
    """Capture forensic HTTP headers while redacting raw session secrets."""
    sanitized: dict[str, str] = {}
    for key, value in request.headers.items():
        if key.lower() in _SENSITIVE_HEADERS:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = _strip_crlf(value)
    return sanitized


def sanitize_query_params(request: Request) -> dict[str, str]:
    """Capture query parameters while redacting credentials and auth tokens."""
    sanitized: dict[str, str] = {}
    for key, value in request.query_params.items():
        if key.lower() in _SENSITIVE_QUERY_PARAMS:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = _strip_crlf(value)
    return sanitized


class ForensicsLogger:
    """Thread-safe append-only JSONL forensic event recorder and reader."""

    def __init__(
        self,
        log_path: Path,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.log_path = log_path
        self._on_event = on_event
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log_event(
        self,
        *,
        event_type: str,
        severity: Severity,
        universe: str,
        request: Request,
        username: str | None = None,
        session_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Serialize and append a forensic telemetry record to forensics.jsonl."""
        record: dict[str, Any] = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(UTC).isoformat(),
            "severity": severity,
            "event_type": event_type,
            "universe": universe,
            "session_id": session_id,
            "ip": extract_client_ip(request),
            "username": username,
            "method": request.method,
            "path": _strip_crlf(request.url.path),
            "query_params": sanitize_query_params(request),
            "user_agent": _strip_crlf(request.headers.get("user-agent", "")),
            "headers": sanitize_headers(request),
            "details": details or {},
        }

        serialized = json.dumps(record, ensure_ascii=False)
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(serialized + "\n")

        if self._on_event is not None:
            try:
                self._on_event(record)
            except Exception as exc:  # noqa: BLE001
                # Alert hooks must never disrupt forensic logging or HTTP responses
                logger.warning("Forensics on_event hook failed: %s", type(exc).__name__)

        return record

    def read_events(self, limit: int = 200) -> list[dict[str, Any]]:
        """Read the most recent forensic events (newest first)."""
        with self._lock:
            if not self.log_path.exists():
                return []
            lines = self.log_path.read_text(encoding="utf-8").splitlines()

        events: list[dict[str, Any]] = []
        for line in reversed(lines):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                events.append(json.loads(stripped))
            except json.JSONDecodeError:
                continue
            if len(events) >= limit:
                break
        return events
