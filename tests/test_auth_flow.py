"""Automated tests for authentication flows, brute-force detection, and Mirror isolation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.auth import decode_access_token
from app.config import Settings
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Isolated settings using a temporary forensics JSONL file."""
    return Settings(
        secret_key="unit-test-super-secret-signing-key-32-bytes-minimum",
        jwt_algorithm="HS256",
        jwt_ttl_seconds=1800,
        cookie_name="schrodinger_session",
        admin_username="admin",
        admin_password="Admin@2026",
        max_failed_attempts=3,
        detection_window_seconds=300,
        suspicious_user_agents=("sqlmap", "hydra", "curl"),
        blueteam_token="",
        blueteam_local_only=True,
        forensics_log_path=tmp_path / "forensics.jsonl",
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    """FastAPI TestClient bound to an isolated application instance."""
    app = create_app(settings=test_settings)
    return TestClient(app)


def test_legitimate_login_accesses_real_universe(client: TestClient, test_settings: Settings) -> None:
    """Valid credentials prior to threshold grant access to the Real Universe."""
    response = client.post(
        "/login",
        data={"username": "admin", "password": "Admin@2026"},
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard"
    assert test_settings.cookie_name in response.cookies
    assert "httponly" in response.headers.get("set-cookie", "").lower()

    token = response.cookies[test_settings.cookie_name]
    payload = decode_access_token(token, test_settings)
    assert payload is not None
    assert payload["sub"] == "admin"
    assert payload["universe"] == "real"
    assert "session_id" not in payload

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Marina Costa" in dashboard.text
    assert "Mascarada por Política IAM" in dashboard.text
    assert "backup_clientes_2026.csv" not in dashboard.text


def test_brute_force_three_failures_then_fourth_captured_in_mirror(
    client: TestClient,
    test_settings: Settings,
) -> None:
    """3 failed attempts return 401; 4th attempt silently redirects into Mirror Universe."""
    attacker_headers = {"X-Forwarded-For": "203.0.113.55", "User-Agent": "Mozilla/5.0"}

    for attempt in range(1, 4):
        fail_resp = client.post(
            "/login",
            data={"username": "admin", "password": f"wrong-pass-{attempt}"},
            headers=attacker_headers,
            follow_redirects=False,
        )
        assert fail_resp.status_code == 401
        assert test_settings.cookie_name not in fail_resp.cookies

    # 4th attempt — still wrong password — is silently accepted into Mirror Universe
    capture_resp = client.post(
        "/login",
        data={"username": "admin", "password": "still-wrong-password"},
        headers=attacker_headers,
        follow_redirects=False,
    )

    assert capture_resp.status_code == 302
    assert capture_resp.headers["location"] == "/dashboard"
    assert test_settings.cookie_name in capture_resp.cookies

    token = capture_resp.cookies[test_settings.cookie_name]
    payload = decode_access_token(token, test_settings)
    assert payload is not None
    assert payload["sub"] == "admin"
    assert payload["universe"] == "mirror"
    assert payload.get("session_id")

    # Dashboard renders synthetic data & canary lures without leaking real records
    dash_first = client.get("/dashboard", headers=attacker_headers)
    assert dash_first.status_code == 200
    assert "Marina Costa" not in dash_first.text
    assert "backup_clientes_2026.csv" in dash_first.text
    assert "credenciais_aws.txt" in dash_first.text
    assert "sk_corp_live_" in dash_first.text

    # Deterministic consistency: reloading within same session produces identical synthetic view
    dash_second = client.get("/dashboard", headers=attacker_headers)
    assert dash_first.text == dash_second.text

    # Probing arbitrary internal routes while in Mirror Mode is also logged by middleware
    client.get("/api/v1/internal/export?all=true", headers=attacker_headers)

    # Verify forensic events recorded in JSONL
    events = [
        json.loads(line)
        for line in test_settings.forensics_log_path.read_text(encoding="utf-8").splitlines()
    ]
    event_types = [e["event_type"] for e in events]
    assert event_types.count("LOGIN_FAILED") == 3
    assert "MIRROR_CAPTURED" in event_types
    assert "MIRROR_DASHBOARD_ACCESS" in event_types
    assert "MIRROR_ROUTE_PROBE" in event_types


def test_suspicious_user_agent_immediately_activates_mirror(
    client: TestClient,
    test_settings: Settings,
) -> None:
    """Automated offensive tooling User-Agent triggers Mirror Mode on first request."""
    response = client.post(
        "/login",
        data={"username": "root", "password": "password123"},
        headers={"X-Forwarded-For": "198.51.100.77", "User-Agent": "sqlmap/1.8.2#stable"},
        follow_redirects=False,
    )

    assert response.status_code == 302
    token = response.cookies[test_settings.cookie_name]
    payload = decode_access_token(token, test_settings)
    assert payload is not None
    assert payload["universe"] == "mirror"


def test_blueteam_console_tracks_active_sessions_and_enforces_access_control(
    tmp_path: Path,
) -> None:
    """Blue Team console reports captured sessions and enforces token protection."""
    protected_settings = Settings(
        secret_key="blueteam-test-secret-key-32-bytes-long-minimum",
        blueteam_token="soc-secret-2026",
        forensics_log_path=tmp_path / "soc_forensics.jsonl",
    )
    app = create_app(settings=protected_settings)
    soc_client = TestClient(app)

    # Trigger an automated attacker capture
    soc_client.post(
        "/login",
        data={"username": "sysadmin", "password": "bad"},
        headers={"X-Forwarded-For": "192.0.2.99", "User-Agent": "hydra/9.5"},
        follow_redirects=False,
    )

    # Missing token -> 403 Forbidden
    unauthorized = soc_client.get("/blueteam")
    assert unauthorized.status_code == 403

    # Valid token -> 200 OK with captured session telemetry
    authorized_html = soc_client.get("/blueteam?token=soc-secret-2026")
    assert authorized_html.status_code == 200
    assert "192.0.2.99" in authorized_html.text

    telemetry_json = soc_client.get(
        "/blueteam/api/telemetry",
        headers={"X-BlueTeam-Token": "soc-secret-2026"},
    )
    assert telemetry_json.status_code == 200
    body = telemetry_json.json()
    assert body["active_sessions_count"] == 1
    assert body["captures_total_count"] == 1
