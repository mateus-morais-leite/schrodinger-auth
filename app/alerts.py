"""Asynchronous real-time SOC alert dispatcher for Discord, Slack, and Telegram."""

from __future__ import annotations

import asyncio
import html
import json
import logging
import threading
import time
from typing import Any

import httpx

from app.config import Settings

logger = logging.getLogger("schrodinger.alerts")

SEVERITY_RANK: dict[str, int] = {
    "INFO": 10,
    "WARNING": 20,
    "HIGH": 30,
    "CRITICAL": 40,
}

_DISCORD_COLORS: dict[str, int] = {
    "CRITICAL": 0xEF4444,  # Red
    "HIGH": 0xF97316,      # Orange
    "WARNING": 0x38BDF8,   # Cyan
    "INFO": 0x94A3B8,      # Slate
}

_SLACK_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "WARNING": "#38bdf8",
    "INFO": "#94a3b8",
}


def _compact_details(details: dict[str, Any] | None, max_len: int = 400) -> str:
    if not details:
        return "-"
    serialized = json.dumps(details, ensure_ascii=False, sort_keys=True)
    if len(serialized) > max_len:
        return serialized[: max_len - 3] + "..."
    return serialized


def build_discord_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Format a forensic event into a Discord Webhook embed payload."""
    severity = str(event.get("severity", "INFO")).upper()
    event_type = str(event.get("event_type", "UNKNOWN_EVENT"))
    ip = str(event.get("ip", "unknown"))
    username = str(event.get("username") or "-")
    universe = str(event.get("universe", "unknown"))
    session_id = str(event.get("session_id") or "-")
    method = str(event.get("method", ""))
    path = str(event.get("path", ""))
    timestamp = str(event.get("timestamp", ""))
    details_str = _compact_details(event.get("details"))

    embed: dict[str, Any] = {
        "title": f"[{severity}] {event_type}",
        "description": f"Atividade de deception detectada no gateway `{method} {path}`.",
        "color": _DISCORD_COLORS.get(severity, 0x94A3B8),
        "fields": [
            {"name": "IP de Origem", "value": f"`{ip}`", "inline": True},
            {"name": "Usuário", "value": f"`{username}`", "inline": True},
            {"name": "Universo", "value": f"`{universe}`", "inline": True},
            {"name": "Session ID", "value": f"`{session_id}`", "inline": False},
            {"name": "Detalhes", "value": f"```json\n{details_str}\n```", "inline": False},
        ],
        "footer": {"text": "Schrödinger-Auth // Active Cyber Deception SOC"},
    }
    if timestamp:
        embed["timestamp"] = timestamp

    return {
        "username": "Schrödinger-Auth SOC",
        "embeds": [embed],
    }


def build_slack_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Format a forensic event into a Slack Incoming Webhook payload."""
    severity = str(event.get("severity", "INFO")).upper()
    event_type = str(event.get("event_type", "UNKNOWN_EVENT"))
    ip = str(event.get("ip", "unknown"))
    username = str(event.get("username") or "-")
    universe = str(event.get("universe", "unknown"))
    session_id = str(event.get("session_id") or "-")
    method = str(event.get("method", ""))
    path = str(event.get("path", ""))
    details_str = _compact_details(event.get("details"))

    summary = f"[{severity}] {event_type} | IP: {ip} | Route: {method} {path}"
    return {
        "text": summary,
        "attachments": [
            {
                "color": _SLACK_COLORS.get(severity, "#94a3b8"),
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": f"Schrödinger-Auth [{severity}] {event_type}",
                        },
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*IP de Origem:*\n`{ip}`"},
                            {"type": "mrkdwn", "text": f"*Usuário:*\n`{username}`"},
                            {"type": "mrkdwn", "text": f"*Universo:*\n`{universe}`"},
                            {"type": "mrkdwn", "text": f"*Rota:*\n`{method} {path}`"},
                        ],
                    },
                    {
                        "type": "context",
                        "elements": [
                            {
                                "type": "mrkdwn",
                                "text": f"Session: `{session_id}` | Detalhes: `{details_str}`",
                            }
                        ],
                    },
                ],
            }
        ],
    }


def build_telegram_payload(event: dict[str, Any], chat_id: str) -> dict[str, Any]:
    """Format a forensic event into an HTML-escaped Telegram sendMessage payload."""
    severity = html.escape(str(event.get("severity", "INFO")).upper())
    event_type = html.escape(str(event.get("event_type", "UNKNOWN_EVENT")))
    ip = html.escape(str(event.get("ip", "unknown")))
    username = html.escape(str(event.get("username") or "-"))
    universe = html.escape(str(event.get("universe", "unknown")))
    session_id = html.escape(str(event.get("session_id") or "-"))
    route = html.escape(f"{event.get('method', '')} {event.get('path', '')}".strip())
    details_str = html.escape(_compact_details(event.get("details")))

    text = (
        f"<b>[Schrödinger-Auth | {severity}] {event_type}</b>\n"
        f"<b>IP:</b> <code>{ip}</code>\n"
        f"<b>Usuário:</b> <code>{username}</code>\n"
        f"<b>Universo:</b> <code>{universe}</code>\n"
        f"<b>Rota:</b> <code>{route}</code>\n"
        f"<b>Session:</b> <code>{session_id}</code>\n"
        f"<b>Detalhes:</b> <code>{details_str}</code>"
    )
    return {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }


class AlertDispatcher:
    """Non-blocking, deduplicated webhook alert dispatcher for SOC channels."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self._transport = transport
        self._lock = threading.Lock()
        self._last_sent: dict[tuple[str, str], float] = {}
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    def _has_any_channel(self) -> bool:
        return bool(
            self.settings.discord_webhook_url
            or self.settings.slack_webhook_url
            or (self.settings.telegram_bot_token and self.settings.telegram_chat_id)
        )

    def should_alert(self, event: dict[str, Any]) -> bool:
        """Return True if alerts are enabled, a channel exists, and severity meets threshold."""
        if not self.settings.alerts_enabled or not self._has_any_channel():
            return False
        event_sev = SEVERITY_RANK.get(str(event.get("severity", "INFO")).upper(), 0)
        min_sev = SEVERITY_RANK.get(self.settings.alert_min_severity.strip().upper(), 30)
        return event_sev >= min_sev

    def _claim_dedup_slot(self, event: dict[str, Any], now: float | None = None) -> bool:
        """Reserve a deduplication window for (session_id|ip, event_type).

        Returns True if the alert should be sent, False if suppressed as a duplicate.
        """
        window = max(0, int(self.settings.alert_dedup_seconds))
        if window == 0:
            return True

        current = now if now is not None else time.monotonic()
        scope_id = str(event.get("session_id") or event.get("ip") or "unknown")
        key = (scope_id, str(event.get("event_type", "UNKNOWN")))

        with self._lock:
            if len(self._last_sent) > 2048:
                cutoff = current - window
                self._last_sent = {k: ts for k, ts in self._last_sent.items() if ts >= cutoff}

            last_ts = self._last_sent.get(key)
            if last_ts is not None and (current - last_ts) < window:
                return False
            self._last_sent[key] = current
            return True

    async def _post_json(
        self,
        client: httpx.AsyncClient,
        channel: str,
        url: str,
        payload: dict[str, Any],
    ) -> tuple[str, bool]:
        try:
            response = await client.post(url, json=payload)
            if 200 <= response.status_code < 300:
                return channel, True
            logger.warning("Alert webhook '%s' returned HTTP %s", channel, response.status_code)
            return channel, False
        except (httpx.HTTPError, OSError) as exc:
            # Never log raw webhook URL/token to prevent secret leakage
            logger.warning("Alert webhook '%s' delivery failed: %s", channel, type(exc).__name__)
            return channel, False

    async def _send_to_channels(self, event: dict[str, Any]) -> dict[str, bool]:
        timeout = httpx.Timeout(max(0.5, float(self.settings.alert_timeout_seconds)))
        async with httpx.AsyncClient(timeout=timeout, transport=self._transport) as client:
            coros = []
            if self.settings.discord_webhook_url:
                coros.append(
                    self._post_json(
                        client,
                        "discord",
                        self.settings.discord_webhook_url,
                        build_discord_payload(event),
                    )
                )
            if self.settings.slack_webhook_url:
                coros.append(
                    self._post_json(
                        client,
                        "slack",
                        self.settings.slack_webhook_url,
                        build_slack_payload(event),
                    )
                )
            if self.settings.telegram_bot_token and self.settings.telegram_chat_id:
                telegram_url = (
                    f"https://api.telegram.org/bot{self.settings.telegram_bot_token}/sendMessage"
                )
                coros.append(
                    self._post_json(
                        client,
                        "telegram",
                        telegram_url,
                        build_telegram_payload(event, self.settings.telegram_chat_id),
                    )
                )

            if not coros:
                return {}

            results = await asyncio.gather(*coros, return_exceptions=False)
            return dict(results)

    async def dispatch(self, event: dict[str, Any]) -> dict[str, bool]:
        """Evaluate threshold + deduplication and send alerts asynchronously."""
        if not self.should_alert(event):
            return {}
        if not self._claim_dedup_slot(event):
            return {}
        return await self._send_to_channels(event)

    def dispatch_background(self, event: dict[str, Any]) -> None:
        """Schedule non-blocking alert delivery on the running event loop."""
        if not self.should_alert(event):
            return
        if not self._claim_dedup_slot(event):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        task = loop.create_task(self._send_to_channels(event))
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
