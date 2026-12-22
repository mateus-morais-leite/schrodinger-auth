"""Automated tests for Canary Token generation, exfiltration downloads, and forensic alerts."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_canary_token_download_triggers_critical_forensic_alert(tmp_path: Path) -> None:
    """Clicking a Canary Token lure serves a realistic file and logs CANARY_TRIGGERED."""
    log_file = tmp_path / "canary_forensics.jsonl"
    settings = Settings(
        secret_key="canary-test-secret-key-with-sufficient-entropy-2026",
        max_failed_attempts=3,
        forensics_log_path=log_file,
    )
    client = TestClient(create_app(settings=settings))
    attacker_headers = {
        "X-Forwarded-For": "198.51.100.42",
        "User-Agent": "curl/8.7.1",
    }

    # 1. Attacker is silently diverted into Mirror Mode (curl User-Agent)
    login_resp = client.post(
        "/login",
        data={"username": "finance_admin", "password": "wrong"},
        headers=attacker_headers,
        follow_redirects=False,
    )
    assert login_resp.status_code == 302

    # 2. Attacker loads Mirror Dashboard and discovers Canary Token links
    dashboard_resp = client.get("/dashboard", headers=attacker_headers)
    assert dashboard_resp.status_code == 200

    canary_urls = re.findall(r'href="(/canary/[a-f0-9]+)"', dashboard_resp.text)
    assert len(canary_urls) >= 2

    # 3. Attacker downloads the first decoy file (backup_clientes_2026.csv)
    canary_url = canary_urls[0]
    download_resp = client.get(canary_url, headers=attacker_headers)
    assert download_resp.status_code == 200
    assert "attachment;" in download_resp.headers.get("content-disposition", "")
    assert "backup_clientes_2026.csv" in download_resp.headers.get("content-disposition", "")
    assert "email_corporativo" in download_resp.text

    # 4. Verify CRITICAL CANARY_TRIGGERED event is written to forensics.jsonl
    assert log_file.exists()
    events = [
        json.loads(line)
        for line in log_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    canary_events = [e for e in events if e["event_type"] == "CANARY_TRIGGERED"]
    assert len(canary_events) == 1

    alert = canary_events[0]
    assert alert["severity"] == "CRITICAL"
    assert alert["universe"] == "mirror"
    assert alert["ip"] == "198.51.100.42"
    assert alert["username"] == "finance_admin"
    assert alert["session_id"] is not None
    assert alert["details"]["filename"] == "backup_clientes_2026.csv"
    assert canary_url.endswith(alert["details"]["token_id"])

    # 5. Blue Team telemetry reflects the Canary alert count on the active session
    soc_resp = client.get("/blueteam/api/telemetry")
    assert soc_resp.status_code == 200
    soc_data = soc_resp.json()
    assert soc_data["canary_alerts_count"] == 1
    assert soc_data["active_sessions"][0]["canary_triggers"] == 1


def test_unregistered_canary_probe_still_alerts_blueteam(tmp_path: Path) -> None:
    """Direct external probing of an unknown canary token still records CRITICAL telemetry."""
    log_file = tmp_path / "probe_forensics.jsonl"
    settings = Settings(
        secret_key="probe-test-secret-key-with-sufficient-entropy-2026",
        forensics_log_path=log_file,
    )
    client = TestClient(create_app(settings=settings))

    probe_resp = client.get(
        "/canary/deadbeefcafebabe12345678",
        headers={"X-Forwarded-For": "203.0.113.200", "User-Agent": "python-httpx/0.27"},
    )
    assert probe_resp.status_code == 200
    assert "vault_export.txt" in probe_resp.headers.get("content-disposition", "")

    events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 1
    assert events[0]["event_type"] == "CANARY_TRIGGERED"
    assert events[0]["severity"] == "CRITICAL"
    assert events[0]["ip"] == "203.0.113.200"
    assert events[0]["details"]["token_id"] == "deadbeefcafebabe12345678"
