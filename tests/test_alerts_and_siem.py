"""Automated tests for v0.4.0 real-time SOC webhooks and SIEM exporters (CEF/ECS/JSONL)."""

from __future__ import annotations

import asyncio
import html
import json
import re
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.alerts import (
    AlertDispatcher,
    build_discord_payload,
    build_slack_payload,
    build_telegram_payload,
)
from app.config import Settings
from app.main import create_app
from app.siem import (
    escape_cef_extension,
    escape_cef_header,
    event_to_cef,
    event_to_ecs,
    format_cef_export,
    format_ecs_export,
)


def _sample_event(**overrides) -> dict:
    event = {
        "event_id": "evt-001",
        "timestamp": "2026-12-23T15:00:00+00:00",
        "severity": "CRITICAL",
        "event_type": "CANARY_TRIGGERED",
        "universe": "mirror",
        "session_id": "sess-abc-123",
        "ip": "203.0.113.77",
        "username": "finance_admin",
        "method": "GET",
        "path": "/canary/deadbeef1234",
        "user_agent": "curl/8.8.0",
        "details": {"filename": "backup_clientes_2026.csv", "token_id": "deadbeef1234"},
    }
    event.update(overrides)
    return event


def _alert_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = {
        "secret_key": "v040-alerts-siem-test-secret-key-32-bytes-minimum",
        "alerts_enabled": True,
        "alert_min_severity": "HIGH",
        "alert_timeout_seconds": 1.5,
        "alert_dedup_seconds": 30,
        "discord_webhook_url": "https://discord.example.test/api/webhooks/1/tok",
        "slack_webhook_url": "https://hooks.slack.example.test/services/T/B/X",
        "telegram_bot_token": "123456:TEST_BOT_TOKEN",
        "telegram_chat_id": "-100999888777",
        "tarpit_enabled": False,
        "forensics_log_path": tmp_path / "soc_v040.jsonl",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_webhook_payload_builders_and_html_escaping() -> None:
    """Discord, Slack, and Telegram payloads contain expected formatting and escape HTML."""
    critical = _sample_event(severity="CRITICAL")
    high = _sample_event(severity="HIGH", event_type="TRAP_ENDPOINT_TRIGGERED")

    discord_crit = build_discord_payload(critical)
    assert discord_crit["embeds"][0]["color"] == 0xEF4444
    assert "[CRITICAL] CANARY_TRIGGERED" in discord_crit["embeds"][0]["title"]
    assert discord_crit["embeds"][0]["timestamp"] == critical["timestamp"]

    discord_high = build_discord_payload(high)
    assert discord_high["embeds"][0]["color"] == 0xF97316

    slack = build_slack_payload(critical)
    assert "[CRITICAL] CANARY_TRIGGERED" in slack["text"]
    assert slack["attachments"][0]["color"] == "#ef4444"
    assert len(slack["attachments"][0]["blocks"]) == 3

    xss_event = _sample_event(username="<script>alert(1)</script>")
    telegram = build_telegram_payload(xss_event, chat_id="-1001")
    assert telegram["chat_id"] == "-1001"
    assert telegram["parse_mode"] == "HTML"
    assert "<script>" not in telegram["text"]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in telegram["text"]


def test_alert_dispatcher_sends_all_channels_with_threshold_and_dedup(tmp_path: Path) -> None:
    """AlertDispatcher delivers to Discord, Slack, and Telegram, filters severity, and deduplicates."""
    captured_requests: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"ok": True})

    dispatcher = AlertDispatcher(
        settings=_alert_settings(tmp_path),
        transport=httpx.MockTransport(handler),
    )

    # Low severity is ignored when ALERT_MIN_SEVERITY=HIGH
    low_result = asyncio.run(dispatcher.dispatch(_sample_event(severity="WARNING")))
    assert low_result == {}
    assert captured_requests == []

    # First CRITICAL event dispatches to all 3 channels
    first_result = asyncio.run(dispatcher.dispatch(_sample_event(severity="CRITICAL")))
    assert first_result == {"discord": True, "slack": True, "telegram": True}
    assert len(captured_requests) == 3
    urls = [u for u, _ in captured_requests]
    assert any("discord.example.test" in u for u in urls)
    assert any("slack.example.test" in u for u in urls)
    assert any("api.telegram.org/bot123456:TEST_BOT_TOKEN/sendMessage" in u for u in urls)

    # Duplicate (session_id, event_type) within dedup window is suppressed
    dup_result = asyncio.run(dispatcher.dispatch(_sample_event(severity="CRITICAL")))
    assert dup_result == {}
    assert len(captured_requests) == 3

    # Different event_type for same session passes deduplication
    other_result = asyncio.run(
        dispatcher.dispatch(_sample_event(severity="HIGH", event_type="TRAP_ENDPOINT_TRIGGERED"))
    )
    assert other_result == {"discord": True, "slack": True, "telegram": True}
    assert len(captured_requests) == 6


def test_alert_dispatcher_resilient_to_timeout_and_http_errors(tmp_path: Path) -> None:
    """Webhook failures or timeouts return False per channel and never break HTTP trap routes."""

    def failing_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "discord" in url:
            raise httpx.ReadTimeout("simulated timeout")
        if "slack" in url:
            return httpx.Response(500, text="internal error")
        return httpx.Response(200, json={"ok": True})

    settings = _alert_settings(tmp_path)
    dispatcher = AlertDispatcher(settings=settings, transport=httpx.MockTransport(failing_handler))

    result = asyncio.run(dispatcher.dispatch(_sample_event(severity="CRITICAL")))
    assert result == {"discord": False, "slack": False, "telegram": True}

    # End-to-end check: trap route completes 200 OK even when webhooks fail
    app = create_app(settings=settings, alert_dispatcher=dispatcher)
    client = TestClient(app)
    resp = client.get("/.env", headers={"X-Forwarded-For": "198.51.100.55", "User-Agent": "curl/8.7"})
    assert resp.status_code == 200
    assert "DATABASE_URL=" in resp.text


def test_alert_dispatcher_disabled_or_missing_channels(tmp_path: Path) -> None:
    """No alerts are sent when ALERTS_ENABLED=false or no channel is configured."""
    disabled = AlertDispatcher(settings=_alert_settings(tmp_path, alerts_enabled=False))
    assert disabled.should_alert(_sample_event()) is False
    assert asyncio.run(disabled.dispatch(_sample_event())) == {}

    no_channel = AlertDispatcher(
        settings=_alert_settings(
            tmp_path,
            discord_webhook_url="",
            slack_webhook_url="",
            telegram_bot_token="",
            telegram_chat_id="",
        )
    )
    assert no_channel.should_alert(_sample_event()) is False


def test_cef_formatter_escapes_injection_characters() -> None:
    """CEF output strictly escapes pipes, backslashes, equals signs, and CRLF newlines."""
    assert escape_cef_header("a|b\\c\r\nd") == "a\\|b\\\\c  d"
    assert escape_cef_extension("k=v\\x\r\ny") == "k\\=v\\\\x  y"

    malicious_event = _sample_event(
        event_type="CANARY|TRIGGERED\r\nFAKE",
        username="admin=root\nspoof",
        user_agent="curl/8.8\r\nInjected: yes",
        details={"note": "a=b\\c\nd"},
    )
    line = event_to_cef(malicious_event, version="0.4.0")
    assert "\n" not in line and "\r" not in line
    assert line.startswith("CEF:0|SchrodingerAuth|DeceptionGateway|0.4.0|")

    # Exactly 7 unescaped pipe delimiters separate CEF header from extensions
    unescaped_pipes = re.findall(r"(?<!\\)\|", line)
    assert len(unescaped_pipes) == 7
    assert "suser=admin\\=root spoof" in line
    assert "src=203.0.113.77" in line
    assert "cs1=mirror cs1Label=Universe" in line
    assert "cs2=sess-abc-123 cs2Label=SessionID" in line

    exported = format_cef_export([malicious_event], version="0.4.0")
    assert exported.endswith("\n")
    assert len(exported.splitlines()) == 1


def test_ecs_formatter_maps_standard_fields() -> None:
    """ECS export produces valid NDJSON with standard Elastic Common Schema fields."""
    ev_crit = _sample_event(severity="CRITICAL")
    ev_info = _sample_event(severity="INFO", event_type="MIRROR_DASHBOARD_ACCESS", username=None)

    doc_crit = event_to_ecs(ev_crit, version="0.4.0")
    assert doc_crit["@timestamp"] == ev_crit["timestamp"]
    assert doc_crit["event"]["kind"] == "alert"
    assert doc_crit["event"]["category"] == ["authentication", "intrusion_detection"]
    assert doc_crit["event"]["action"] == "CANARY_TRIGGERED"
    assert doc_crit["event"]["severity"] == 10
    assert doc_crit["source"]["ip"] == "203.0.113.77"
    assert doc_crit["user"]["name"] == "finance_admin"
    assert doc_crit["user_agent"]["original"] == "curl/8.8.0"
    assert doc_crit["url"]["path"] == "/canary/deadbeef1234"
    assert doc_crit["schrodinger"]["universe"] == "mirror"
    assert doc_crit["schrodinger"]["session_id"] == "sess-abc-123"

    doc_info = event_to_ecs(ev_info, version="0.4.0")
    assert doc_info["event"]["kind"] == "event"
    assert "user" not in doc_info

    ndjson = format_ecs_export([ev_crit, ev_info], version="0.4.0")
    parsed_lines = [json.loads(line) for line in ndjson.splitlines()]
    assert len(parsed_lines) == 2


def test_blueteam_siem_export_endpoints_and_auth(tmp_path: Path) -> None:
    """GET /blueteam/api/export serves CEF/ECS/JSONL downloads, rejects bad formats, and enforces auth."""
    settings = _alert_settings(
        tmp_path,
        alerts_enabled=False,
        blueteam_token="soc-export-secret",
    )
    client = TestClient(create_app(settings=settings))

    # Generate forensic events (login capture + canary trigger)
    headers = {"X-Forwarded-For": "198.51.100.123", "User-Agent": "curl/8.7.1"}
    client.post("/login", data={"username": "admin", "password": "bad"}, headers=headers, follow_redirects=False)
    client.get("/canary/deadbeefcafebabe12345678", headers=headers)

    # Unauthorized export -> 403
    assert client.get("/blueteam/api/export?format=cef").status_code == 403

    tok_headers = {"X-BlueTeam-Token": "soc-export-secret"}

    # CEF export
    cef_resp = client.get("/blueteam/api/export?format=cef&limit=100", headers=tok_headers)
    assert cef_resp.status_code == 200
    assert "schrodinger_forensics.cef" in cef_resp.headers.get("content-disposition", "")
    assert "CEF:0|SchrodingerAuth|DeceptionGateway|" in cef_resp.text
    assert "CANARY_TRIGGERED" in cef_resp.text

    # ECS export
    ecs_resp = client.get("/blueteam/api/export?format=ecs&limit=100", headers=tok_headers)
    assert ecs_resp.status_code == 200
    assert "application/x-ndjson" in ecs_resp.headers.get("content-type", "")
    assert "schrodinger_forensics_ecs.ndjson" in ecs_resp.headers.get("content-disposition", "")
    ecs_docs = [json.loads(line) for line in ecs_resp.text.splitlines()]
    assert any(d["event"]["action"] == "CANARY_TRIGGERED" for d in ecs_docs)

    # JSONL export
    jsonl_resp = client.get("/blueteam/api/export?format=jsonl&limit=100", headers=tok_headers)
    assert jsonl_resp.status_code == 200
    assert "schrodinger_forensics.jsonl" in jsonl_resp.headers.get("content-disposition", "")
    jsonl_docs = [json.loads(line) for line in jsonl_resp.text.splitlines()]
    assert len(jsonl_docs) >= 2

    # Invalid format -> 400
    bad_resp = client.get("/blueteam/api/export?format=xml", headers=tok_headers)
    assert bad_resp.status_code == 400

    # HTML console renders quick-export buttons preserving token query parameter
    html_resp = client.get("/blueteam?token=soc-export-secret")
    assert html_resp.status_code == 200
    assert "Exportar CEF" in html_resp.text
    assert "Exportar ECS" in html_resp.text
    assert "Exportar JSONL" in html_resp.text
    assert "format=cef&limit=500&token=soc-export-secret" in html.unescape(html_resp.text)
