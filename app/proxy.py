"""Transparent asynchronous Reverse Proxy forwarding legitimate traffic to UPSTREAM_URL."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from fastapi import Request, Response
from fastapi.responses import JSONResponse

from app.config import Settings
from app.forensics import extract_client_ip

logger = logging.getLogger("schrodinger.proxy")

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "x-blueteam-token",
    }
)

_PROXY_LOOP_HEADER = "x-schrodinger-proxy-hop"


class UpstreamProxy:
    """Forwards non-mirror HTTP requests to a configured upstream application."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self._transport = transport

    @property
    def enabled(self) -> bool:
        """Return True when UPSTREAM_URL is configured."""
        return bool(self.settings.upstream_url)

    def _build_target_url(self, request: Request) -> str:
        base = self.settings.upstream_url.rstrip("/")
        path = request.url.path
        query = request.url.query
        return f"{base}{path}?{query}" if query else f"{base}{path}"

    def _build_forward_headers(self, request: Request) -> dict[str, str]:
        connection_nominated = {
            item.strip().lower()
            for item in request.headers.get("connection", "").split(",")
            if item.strip()
        }
        blocked = _HOP_BY_HOP_HEADERS | connection_nominated
        headers: dict[str, str] = {}
        for key, value in request.headers.items():
            if key.lower() not in blocked:
                headers[key] = value
        headers["X-Forwarded-For"] = extract_client_ip(request)
        headers["X-Forwarded-Proto"] = request.url.scheme
        headers[_PROXY_LOOP_HEADER] = "1"
        return headers

    async def forward(
        self,
        request: Request,
        body_override: bytes | None = None,
    ) -> Response:
        """Proxy an incoming FastAPI request to the configured upstream server."""
        if not self.enabled:
            return JSONResponse(
                content={"detail": "Upstream proxy is not configured"},
                status_code=503,
            )

        if request.headers.get(_PROXY_LOOP_HEADER):
            logger.warning("Upstream proxy loop detected on path=%s", request.url.path)
            return JSONResponse(
                content={"detail": "Proxy loop detected"},
                status_code=508,
            )

        target_url = self._build_target_url(request)
        headers = self._build_forward_headers(request)
        body = body_override if body_override is not None else await request.body()
        timeout = httpx.Timeout(max(1.0, float(self.settings.upstream_timeout_seconds)))

        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                upstream_resp = await client.request(
                    method=request.method,
                    url=target_url,
                    headers=headers,
                    content=body if body else None,
                )
        except (httpx.HTTPError, OSError) as exc:
            logger.warning("Upstream proxy request failed: %s", type(exc).__name__)
            return JSONResponse(
                content={"detail": "Upstream service unavailable"},
                status_code=502,
            )

        out_response = Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
        )
        for key, value in upstream_resp.headers.multi_items():
            if key.lower() not in _HOP_BY_HOP_HEADERS:
                out_response.headers.append(key, value)
        return out_response


def extract_username_from_raw_body(content_type: str, raw_body: bytes) -> str:
    """Best-effort username extraction from raw JSON or form login payload."""
    if not raw_body:
        return ""
    lowered_ct = content_type.lower()
    if "application/json" in lowered_ct:
        import json

        try:
            data: Any = json.loads(raw_body.decode("utf-8", errors="ignore"))
            if isinstance(data, dict):
                return str(data.get("username") or data.get("email") or "").strip()
        except ValueError:
            return ""
    if "application/x-www-form-urlencoded" in lowered_ct:
        from urllib.parse import parse_qs

        parsed = parse_qs(raw_body.decode("utf-8", errors="ignore"))
        values = parsed.get("username") or parsed.get("email") or []
        return str(values[0]).strip() if values else ""
    return ""
