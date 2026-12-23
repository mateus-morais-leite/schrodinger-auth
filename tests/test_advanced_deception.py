"""Automated tests for v0.3.0 progressive tarpit and extra cyber deception trap routes."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.tarpit import compute_tarpit_delay


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = {
        "secret_key": "v030-deception-test-secret-key-at-least-32-bytes-long",
        "max_failed_attempts": 3,
        "detection_window_seconds": 300,
        "suspicious_user_agents": ("sqlmap", "hydra", "curl"),
        "tarpit_enabled": True,
        "tarpit_base_delay_seconds": 0.25,
        "tarpit_step_seconds": 0.5,
        "tarpit_max_delay_seconds": 1.5,
        "forensics_log_path": tmp_path / "advanced_deception.jsonl",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_compute_tarpit_delay_curve_and_cap(tmp_path: Path) -> None:
    """Progressive tarpit scales linearly per action and respects upper bound and disable flag."""
    settings = _make_settings(tmp_path)

    assert compute_tarpit_delay(1, settings) == 0.25
    assert compute_tarpit_delay(2, settings) == 0.75
    assert compute_tarpit_delay(3, settings) == 1.25
    assert compute_tarpit_delay(4, settings) == 1.5
    assert compute_tarpit_delay(10, settings) == 1.5

    disabled = _make_settings(tmp_path, tarpit_enabled=False)
    assert compute_tarpit_delay(1, disabled) == 0.0
    assert compute_tarpit_delay(5, disabled) == 0.0


def test_progressive_tarpit_applies_only_to_mirror_sessions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mirror sessions incur progressively increasing delays; Real sessions experience zero delay."""
    recorded_delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        recorded_delays.append(seconds)

    monkeypatch.setattr("app.tarpit.asyncio.sleep", fake_sleep)

    settings = _make_settings(tmp_path)
    app = create_app(settings=settings)

    # 1. Legitimate Real user -> 0 tarpit delays
    real_client = TestClient(app)
    login_real = real_client.post(
        "/login",
        data={"username": "admin", "password": "Admin@2026"},
        follow_redirects=False,
    )
    assert login_real.status_code == 302
    assert real_client.get("/dashboard").status_code == 200
    assert recorded_delays == []

    # 2. Captured Mirror attacker -> progressive delays across actions
    mirror_client = TestClient(app)
    attacker_headers = {"X-Forwarded-For": "198.51.100.91", "User-Agent": "curl/8.8.0"}
    capture = mirror_client.post(
        "/login",
        data={"username": "root", "password": "wrong"},
        headers=attacker_headers,
        follow_redirects=False,
    )
    assert capture.status_code == 302

    assert mirror_client.get("/dashboard", headers=attacker_headers).status_code == 200
    assert mirror_client.get("/api/v1/export", headers=attacker_headers).status_code == 200
    assert mirror_client.get("/.env", headers=attacker_headers).status_code == 200
    mirror_client.get("/internal/admin/dump", headers=attacker_headers)

    assert recorded_delays == [0.25, 0.75, 1.25, 1.5]

    events = [
        json.loads(line)
        for line in settings.forensics_log_path.read_text(encoding="utf-8").splitlines()
    ]
    probe_events = [e for e in events if e["event_type"] == "MIRROR_ROUTE_PROBE"]
    assert len(probe_events) == 1
    assert probe_events[0]["details"]["tarpit_delay_seconds"] == 1.5


def test_trap_routes_serve_deterministic_decoys_with_live_canaries_for_mirror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """/.env, /.git/config, /api/v1/export (JSON & CSV), and /api/v1/secrets serve decoys with live canaries."""

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr("app.tarpit.asyncio.sleep", no_sleep)

    settings = _make_settings(tmp_path)
    client = TestClient(create_app(settings=settings))
    headers = {"X-Forwarded-For": "203.0.113.150", "User-Agent": "sqlmap/1.8"}

    # Capture into Mirror Universe
    resp = client.post("/login", data={"username": "devops", "password": "bad"}, headers=headers, follow_redirects=False)
    assert resp.status_code == 302

    # 1. /.env trap
    env_resp = client.get("/.env", headers=headers)
    assert env_resp.status_code == 200
    assert "DATABASE_URL=postgresql://" in env_resp.text
    assert "AWS_ACCESS_KEY_ID=AKIA" in env_resp.text
    env_canary_match = re.search(r"/canary/([a-f0-9]+)", env_resp.text)
    assert env_canary_match is not None

    # Triggering the Canary URL embedded inside /.env fires CRITICAL CANARY_TRIGGERED
    canary_resp = client.get(f"/canary/{env_canary_match.group(1)}", headers=headers)
    assert canary_resp.status_code == 200
    assert "dotenv_callback.txt" in canary_resp.headers.get("content-disposition", "")

    # 2. /.git/config trap
    git_resp = client.get("/.git/config", headers=headers)
    assert git_resp.status_code == 200
    assert '[remote "origin"]' in git_resp.text
    assert "ghp_" in git_resp.text

    # 3. /api/v1/export (JSON and CSV)
    export_json = client.get("/api/v1/export", headers=headers)
    assert export_json.status_code == 200
    export_data = export_json.json()
    assert export_data["total_records"] == 8
    assert export_data["next_archive_url"].startswith("/canary/")

    export_csv = client.get("/api/v1/export?format=csv", headers=headers)
    assert export_csv.status_code == 200
    assert "account_id,holder_name,corporate_email" in export_csv.text

    # 4. /api/v1/secrets
    secrets_resp = client.get("/api/v1/secrets", headers=headers)
    assert secrets_resp.status_code == 200
    secrets_data = secrets_resp.json()
    assert "VAULT_MASTER_KEY" in secrets_data["secrets"]
    assert secrets_data["recovery_bundle_url"].startswith("/canary/")

    # 5. Blue Team telemetry reflects trap triggers and canary alerts
    soc = client.get("/blueteam/api/telemetry").json()
    assert soc["tarpit_enabled"] is True
    assert soc["trap_triggers_count"] == 5
    assert soc["canary_alerts_count"] == 1


def test_trap_routes_protect_real_users_and_handle_unauthenticated_probes(
    tmp_path: Path,
) -> None:
    """Real admins get safe 404/403 responses; unauthenticated normal browsers get 401 on API traps."""
    settings = _make_settings(tmp_path, tarpit_enabled=False)
    app = create_app(settings=settings)

    # Real user
    real_client = TestClient(app)
    real_client.post("/login", data={"username": "admin", "password": "Admin@2026"}, follow_redirects=False)
    assert real_client.get("/.env").status_code == 404
    assert real_client.get("/.git/config").status_code == 404
    assert real_client.get("/api/v1/export").status_code == 403
    assert real_client.get("/api/v1/secrets").status_code == 403

    # Unauthenticated normal browser
    anon_client = TestClient(app)
    browser_headers = {"X-Forwarded-For": "198.51.100.22", "User-Agent": "Mozilla/5.0"}
    assert anon_client.get("/api/v1/export", headers=browser_headers).status_code == 401
    assert anon_client.get("/api/v1/secrets", headers=browser_headers).status_code == 401
    # Recon file trap /.env still returns decoy even without auth
    anon_env = anon_client.get("/.env", headers=browser_headers)
    assert anon_env.status_code == 200
    assert "SECRET_KEY=" in anon_env.text

    # Unauthenticated offensive scanner gets decoy directly on /api/v1/export
    scanner_headers = {"X-Forwarded-For": "198.51.100.23", "User-Agent": "curl/8.7.1"}
    scanner_export = anon_client.get("/api/v1/export", headers=scanner_headers)
    assert scanner_export.status_code == 200
    assert "records" in scanner_export.json()
