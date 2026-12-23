"""Asynchronous SOAR / WAF active response dispatcher (Cloudflare WAF + generic SOAR webhook)."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from typing import Any

import httpx

from app.config import Settings

logger = logging.getLogger("schrodinger.soar")

_NON_BLOCKABLE_IPS = frozenset({"", "unknown", "testclient", "127.0.0.1", "::1", "localhost"})


def build_cloudflare_block_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Build a Cloudflare Firewall IP Access Rule payload to block an attacker IP."""
    ip = str(event.get("ip", "unknown"))
    event_type = str(event.get("event_type", "CANARY_TRIGGERED"))
    session_id = str(event.get("session_id") or "-")
    return {
        "mode": "block",
        "configuration": {
            "target": "ip",
            "value": ip,
        },
        "notes": f"Schrodinger-Auth auto-block: {event_type} (session={session_id})",
    }


def build_soar_webhook_payload(event: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """Build a standardized SOAR active-response payload for WAF/n8n/Shuffle/AWS Lambda."""
    return {
        "source": "schrodinger-auth",
        "action": "block_ip",
        "dry_run": dry_run,
        "ip": str(event.get("ip", "unknown")),
        "severity": str(event.get("severity", "CRITICAL")).upper(),
        "event_type": str(event.get("event_type", "CANARY_TRIGGERED")),
        "session_id": event.get("session_id"),
        "username": event.get("username"),
        "timestamp": event.get("timestamp", ""),
        "details": event.get("details") or {},
    }


class SoarResponder:
    """Non-blocking, deduplicated active-response dispatcher for Cloudflare WAF and SOAR webhooks."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self._transport = transport
        self._lock = threading.Lock()
        self._last_triggered: dict[tuple[str, str], float] = {}
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    def _cloudflare_endpoint(self) -> str:
        if not self.settings.cloudflare_api_token:
            return ""
        if self.settings.cloudflare_zone_id:
            return (
                "https://api.cloudflare.com/client/v4/zones/"
                f"{self.settings.cloudflare_zone_id}/firewall/access_rules/rules"
            )
        if self.settings.cloudflare_account_id:
            return (
                "https://api.cloudflare.com/client/v4/accounts/"
                f"{self.settings.cloudflare_account_id}/firewall/access_rules/rules"
            )
        return ""

    def _has_any_target(self) -> bool:
        return bool(self._cloudflare_endpoint() or self.settings.soar_webhook_url)

    def should_trigger(self, event: dict[str, Any]) -> bool:
        """Return True when SOAR is enabled, IP is valid, and event matches configured triggers."""
        if not self.settings.soar_enabled:
            return False
        if not self.settings.soar_dry_run and not self._has_any_target():
            return False

        ip = str(event.get("ip", "")).strip()
        if ip in _NON_BLOCKABLE_IPS:
            return False

        event_type = str(event.get("event_type", "")).strip().upper()
        allowed = {ev.upper() for ev in self.settings.soar_trigger_events}
        return event_type in allowed

    def _claim_dedup_slot(self, event: dict[str, Any], now: float | None = None) -> bool:
        window = max(0, int(self.settings.soar_dedup_seconds))
        if window == 0:
            return True

        current = now if now is not None else time.monotonic()
        key = (str(event.get("ip", "unknown")), str(event.get("event_type", "UNKNOWN")))
        with self._lock:
            if len(self._last_triggered) > 2048:
                cutoff = current - window
                self._last_triggered = {
                    k: ts for k, ts in self._last_triggered.items() if ts >= cutoff
                }
            last_ts = self._last_triggered.get(key)
            if last_ts is not None and (current - last_ts) < window:
                return False
            self._last_triggered[key] = current
            return True

    async def _post_target(
        self,
        client: httpx.AsyncClient,
        name: str,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> tuple[str, bool]:
        try:
            resp = await client.post(url, json=payload, headers=headers)
            if 200 <= resp.status_code < 300:
                return name, True
            logger.warning("SOAR target '%s' returned HTTP %s", name, resp.status_code)
            return name, False
        except (httpx.HTTPError, OSError) as exc:
            # Never log raw API tokens or webhook URLs
            logger.warning("SOAR target '%s' request failed: %s", name, type(exc).__name__)
            return name, False

    async def _execute_actions(self, event: dict[str, Any]) -> dict[str, Any]:
        ip = str(event.get("ip", "unknown"))
        event_type = str(event.get("event_type", "UNKNOWN"))

        if self.settings.soar_dry_run:
            logger.info(
                "SOAR dry-run: would execute block_ip for ip=%s event=%s",
                ip,
                event_type,
            )
            return {
                "dry_run": True,
                "action": "block_ip",
                "ip": ip,
                "event_type": event_type,
                "targets": {},
            }

        timeout = httpx.Timeout(max(0.5, float(self.settings.soar_timeout_seconds)))
        async with httpx.AsyncClient(timeout=timeout, transport=self._transport) as client:
            coros = []
            cf_url = self._cloudflare_endpoint()
            if cf_url:
                coros.append(
                    self._post_target(
                        client,
                        "cloudflare",
                        cf_url,
                        build_cloudflare_block_payload(event),
                        headers={
                            "Authorization": f"Bearer {self.settings.cloudflare_api_token}",
                            "Content-Type": "application/json",
                        },
                    )
                )
            if self.settings.soar_webhook_url:
                soar_headers: dict[str, str] = {"Content-Type": "application/json"}
                if self.settings.soar_auth_header:
                    soar_headers["Authorization"] = self.settings.soar_auth_header
                coros.append(
                    self._post_target(
                        client,
                        "soar_webhook",
                        self.settings.soar_webhook_url,
                        build_soar_webhook_payload(event, dry_run=False),
                        headers=soar_headers,
                    )
                )

            results = dict(await asyncio.gather(*coros, return_exceptions=False)) if coros else {}
            return {
                "dry_run": False,
                "action": "block_ip",
                "ip": ip,
                "event_type": event_type,
                "targets": results,
            }

    async def respond(self, event: dict[str, Any]) -> dict[str, Any]:
        """Evaluate trigger rules + deduplication and execute SOAR/WAF actions."""
        if not self.should_trigger(event):
            return {}
        if not self._claim_dedup_slot(event):
            return {}
        return await self._execute_actions(event)

    def respond_background(self, event: dict[str, Any]) -> None:
        """Schedule non-blocking SOAR/WAF active response on the running event loop."""
        if not self.should_trigger(event):
            return
        if not self._claim_dedup_slot(event):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        task = loop.create_task(self._execute_actions(event))
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
