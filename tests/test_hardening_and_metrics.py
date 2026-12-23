"""Automated tests for v1.0.0 security hardening, cookie flags, SOC metrics, and edge cases."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import fakeredis
from fastapi.testclient import TestClient

from app.auth import create_access_token, decode_access_token
from app.config import Settings, load_settings
from app.main import create_app
from app.routes.blueteam import compute_soc_metrics
from app.state import RedisStateStore


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = dict(
        secret_key="v100-hardening-metrics-test-secret-key-32-bytes-min",
        cookie_secure=False,
        tarpit_enabled=False,
        alerts_enabled=False,
        forensics_log_path=tmp_path / "hardening.jsonl",
    )
    defaults.update(overrides)
    return Settings(**defaults)


def test_security_headers_present_across_routes(tmp_path: Path) -> None:
    """Every HTTP response carries defensive security headers compatible with inline SVG CSP."""
    app = create_app(settings=_make_settings(tmp_path))
    client = TestClient(app)

    for path in ("/login", "/health", "/blueteam", "/does-not-exist-404"):
        resp = client.get(path)
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("referrer-policy") == "no-referrer"
        assert "camera=()" in resp.headers.get("permissions-policy", "")
        csp = resp.headers.get("content-security-policy", "")
        assert "script-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp


def test_cookie_secure_flag_and_logout_attributes(tmp_path: Path) -> None:
    """Session cookie enforces HttpOnly, SameSite=lax, and toggles Secure via COOKIE_SECURE."""
    # Local HTTP mode (cookie_secure=False)
    local_settings = _make_settings(tmp_path, cookie_secure=False)
    local_client = TestClient(create_app(settings=local_settings))
    login_local = local_client.post(
        "/login",
        data={"username": "admin", "password": "Admin@2026"},
        follow_redirects=False,
    )
    set_cookie_local = login_local.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie_local
    assert "samesite=lax" in set_cookie_local
    assert "; secure" not in set_cookie_local

    # Production HTTPS mode (cookie_secure=True)
    prod_settings = _make_settings(tmp_path, cookie_secure=True)
    prod_client = TestClient(create_app(settings=prod_settings))
    login_prod = prod_client.post(
        "/login",
        data={"username": "admin", "password": "Admin@2026"},
        follow_redirects=False,
    )
    set_cookie_prod = login_prod.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie_prod
    assert "samesite=lax" in set_cookie_prod
    assert "secure" in set_cookie_prod

    logout_resp = prod_client.get("/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    assert logout_resp.headers["location"] == "/login"
    logout_cookie = logout_resp.headers.get("set-cookie", "").lower()
    assert "secure" in logout_cookie
    assert "httponly" in logout_cookie


def test_global_exception_handler_hides_traceback_and_keeps_security_headers(tmp_path: Path) -> None:
    """Unhandled exceptions return generic 500 JSON with security headers and zero traceback leak."""
    app = create_app(settings=_make_settings(tmp_path))

    @app.get("/__test_boom")
    async def boom() -> None:
        raise RuntimeError("SUPER_SECRET_DB_PASSWORD_LEAK")

    client = TestClient(app, raise_server_exceptions=False)
    resp = client.get("/__test_boom")
    assert resp.status_code == 500
    assert resp.json() == {"detail": "Internal server error"}
    assert "SUPER_SECRET_DB_PASSWORD_LEAK" not in resp.text
    assert "Traceback" not in resp.text
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"


def test_forensics_redacts_sensitive_query_params_and_strips_crlf(tmp_path: Path) -> None:
    """Sensitive query parameters are redacted and CR/LF characters are neutralized in logs."""
    log_path = tmp_path / "sanitized.jsonl"
    settings = _make_settings(tmp_path, forensics_log_path=log_path)
    client = TestClient(create_app(settings=settings))

    client.get(
        "/canary/deadbeefcafebabe12345678?token=leak-me&password=pw123&ref=ok",
        headers={
            "X-Forwarded-For": "198.51.100.44",
            "User-Agent": "curl/8.8.0\r\nX-Injected: evil",
        },
    )
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 1
    ev = events[0]
    assert ev["query_params"]["token"] == "[REDACTED]"
    assert ev["query_params"]["password"] == "[REDACTED]"
    assert ev["query_params"]["ref"] == "ok"
    assert "\r" not in ev["user_agent"] and "\n" not in ev["user_agent"]


def test_compute_soc_metrics_and_blueteam_api_and_svg_charts(tmp_path: Path) -> None:
    """/blueteam/api/metrics returns 24h buckets, top IPs, event distribution, and tarpit average."""
    now = datetime(2026, 12, 23, 15, 30, tzinfo=timezone.utc)
    sample_events = [
        {
            "timestamp": (now - timedelta(hours=1)).isoformat(),
            "event_type": "MIRROR_CAPTURED",
            "ip": "203.0.113.10",
            "details": {"tarpit_delay_seconds": 0.5},
        },
        {
            "timestamp": (now - timedelta(hours=1)).isoformat(),
            "event_type": "TRAP_ENDPOINT_TRIGGERED",
            "ip": "203.0.113.10",
            "details": {"tarpit_delay_seconds": 1.5},
        },
        {
            "timestamp": now.isoformat(),
            "event_type": "CANARY_TRIGGERED",
            "ip": "198.51.100.20",
            "details": {},
        },
        {
            "timestamp": "not-a-valid-timestamp",
            "event_type": "LOGIN_FAILED",
            "ip": "198.51.100.20",
            "details": {},
        },
    ]

    metrics = compute_soc_metrics(
        events=sample_events,
        active_sessions=[{"session_id": "s1"}],
        now_utc=now,
    )
    assert len(metrics["events_by_hour"]) == 24
    assert sum(b["count"] for b in metrics["events_by_hour"]) == 3
    assert metrics["top_offending_ips"][0]["count"] == 2
    assert metrics["event_type_distribution"]["CANARY_TRIGGERED"] == 1
    assert metrics["active_sessions_count"] == 1
    assert metrics["average_tarpit_delay_seconds"] == 1.0
    assert metrics["total_events_analyzed"] == 4

    # Live HTTP endpoint + auth enforcement + inline SVG rendering
    settings = _make_settings(tmp_path, blueteam_token="soc-metrics-tok")
    client = TestClient(create_app(settings=settings))

    client.post(
        "/login",
        data={"username": "admin", "password": "bad"},
        headers={"X-Forwarded-For": "203.0.113.99", "User-Agent": "curl/8.7"},
        follow_redirects=False,
    )

    assert client.get("/blueteam/api/metrics").status_code == 403
    api_resp = client.get("/blueteam/api/metrics", headers={"X-BlueTeam-Token": "soc-metrics-tok"})
    assert api_resp.status_code == 200
    body = api_resp.json()
    assert len(body["events_by_hour"]) == 24
    assert body["active_sessions_count"] == 1

    html_resp = client.get("/blueteam?token=soc-metrics-tok")
    assert html_resp.status_code == 200
    assert "<svg" in html_resp.text
    assert "Eventos por Hora" in html_resp.text
    assert "Distribuição por Tipo de Evento" in html_resp.text
    assert "Top IPs Ofensores" in html_resp.text
    assert "<script" not in html_resp.text.lower()


def test_auth_root_json_login_bearer_and_redis_ping_failure(tmp_path: Path) -> None:
    """Cover JSON login, root redirects, Bearer auth, invalid JWTs, and degraded /health."""
    settings = _make_settings(tmp_path)
    client = TestClient(create_app(settings=settings))

    # Unauthenticated root redirects to /login
    root_unauth = client.get("/", follow_redirects=False)
    assert root_unauth.status_code == 302
    assert root_unauth.headers["location"] == "/login"

    # Invalid JWT returns None safely
    assert decode_access_token("", settings) is None
    assert decode_access_token("not.a.jwt", settings) is None
    token_real, _ = create_access_token("admin", "real", settings)

    # Bearer token access to /dashboard works cleanly
    dash_bearer = client.get("/dashboard", headers={"Authorization": f"Bearer {token_real}"})
    assert dash_bearer.status_code == 200
    assert "Marina Costa" in dash_bearer.text

    # Unauthenticated /dashboard redirects to /login
    assert client.get("/dashboard", follow_redirects=False).status_code == 302

    # JSON login works identically to form login
    json_login = client.post(
        "/login",
        json={"username": "admin", "password": "Admin@2026"},
        follow_redirects=False,
    )
    assert json_login.status_code == 302

    # Authenticated root redirects to /dashboard
    root_auth = client.get("/", follow_redirects=False)
    assert root_auth.status_code == 302
    assert root_auth.headers["location"] == "/dashboard"

    # Redis ping failure reports 503 degraded on /health
    class BrokenRedisClient(fakeredis.FakeRedis):
        def ping(self, **kwargs):
            raise ConnectionError("redis down")

    broken_store = RedisStateStore(client=BrokenRedisClient(decode_responses=True))
    assert broken_store.ping() is False
    degraded_client = TestClient(create_app(settings=settings, state_store=broken_store))
    health_resp = degraded_client.get("/health")
    assert health_resp.status_code == 503
    assert health_resp.json()["status"] == "degraded"

    # load_settings returns valid defaults
    loaded = load_settings()
    assert loaded.jwt_algorithm == "HS256"
