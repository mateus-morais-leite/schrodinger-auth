"""Automated tests for v1.1.0 Reverse Proxy, PUBLIC_BASE_URL canaries, and SOAR/WAF active response."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.proxy import UpstreamProxy, extract_username_from_raw_body
from app.soar import (
    SoarResponder,
    build_cloudflare_block_payload,
    build_soar_webhook_payload,
)


def _proxy_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = {
        "secret_key": "v110-proxy-soar-test-secret-key-at-least-32-bytes-long",
        "max_failed_attempts": 3,
        "detection_window_seconds": 300,
        "suspicious_user_agents": ("sqlmap", "hydra", "curl"),
        "public_base_url": "https://auth.acme-corp.example",
        "upstream_url": "http://upstream.internal:3000",
        "upstream_timeout_seconds": 5.0,
        "tarpit_enabled": False,
        "alerts_enabled": False,
        "soar_enabled": False,
        "soar_dry_run": True,
        "forensics_log_path": tmp_path / "proxy_soar.jsonl",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_public_base_url_used_in_all_canary_and_trap_decoys(tmp_path: Path) -> None:
    """PUBLIC_BASE_URL replaces localhost in embedded Canary Token URLs across decoys."""
    settings = _proxy_settings(tmp_path, upstream_url="")
    client = TestClient(create_app(settings=settings))
    headers = {"X-Forwarded-For": "203.0.113.45", "User-Agent": "curl/8.8.0"}

    client.post("/login", data={"username": "ops", "password": "bad"}, headers=headers, follow_redirects=False)

    env_resp = client.get("/.env", headers=headers)
    assert env_resp.status_code == 200
    assert "VAULT_AUDIT_CALLBACK=https://auth.acme-corp.example/canary/" in env_resp.text

    git_resp = client.get("/.git/config", headers=headers)
    assert git_resp.status_code == 200
    assert "webhook = https://auth.acme-corp.example/canary/" in git_resp.text

    csv_resp = client.get("/api/v1/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert "# full_archive_url=https://auth.acme-corp.example/canary/" in csv_resp.text


def test_reverse_proxy_forwards_legitimate_traffic_and_isolates_mirror_attackers(tmp_path: Path) -> None:
    """Legitimate users reach UPSTREAM_URL transparently; captured attackers stay confined in Mirror."""
    upstream_hits: list[tuple[str, str]] = []

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        upstream_hits.append((request.method, request.url.path))
        if request.url.path == "/login" and request.method == "POST":
            body = request.content.decode("utf-8")
            if "good-pass" in body:
                return httpx.Response(
                    302,
                    headers={"Location": "/dashboard", "Set-Cookie": "real_app_sid=ok123; Path=/"},
                )
            return httpx.Response(401, json={"detail": "Invalid credentials"})
        if request.url.path == "/api/orders":
            return httpx.Response(200, json={"orders": [101, 102]})
        if request.url.path == "/dashboard":
            return httpx.Response(200, text="REAL CLIENT UPSTREAM DASHBOARD")
        return httpx.Response(200, text=f"UPSTREAM:{request.url.path}")

    settings = _proxy_settings(tmp_path)
    proxy = UpstreamProxy(settings=settings, transport=httpx.MockTransport(upstream_handler))
    app = create_app(settings=settings, upstream_proxy=proxy)

    # /health reports proxy mode
    health = TestClient(app).get("/health").json()
    assert health["mode"] == "proxy"

    # 1. Legitimate client transparently reaches upstream login, dashboard, and custom API
    real_client = TestClient(app)
    assert "UPSTREAM:/" in real_client.get("/").text
    assert "UPSTREAM:/login" in real_client.get("/login").text

    ok_login = real_client.post(
        "/login",
        data={"username": "alice", "password": "good-pass"},
        headers={"X-Forwarded-For": "198.51.100.10", "User-Agent": "Mozilla/5.0"},
        follow_redirects=False,
    )
    assert ok_login.status_code == 302
    assert "real_app_sid=ok123" in ok_login.headers.get("set-cookie", "")
    assert real_client.get("/dashboard").text == "REAL CLIENT UPSTREAM DASHBOARD"
    assert real_client.get("/api/orders").json() == {"orders": [101, 102]}
    assert real_client.get("/logout").text == "UPSTREAM:/logout"

    # 2. Brute-force attacker fails 3x against upstream, then 4th attempt is captured into Mirror
    attacker_client = TestClient(app)
    attacker_headers = {"X-Forwarded-For": "203.0.113.99", "User-Agent": "Mozilla/5.0"}

    for attempt in range(1, 4):
        fail_resp = attacker_client.post(
            "/login",
            data={"username": "alice", "password": f"bad-{attempt}"},
            headers=attacker_headers,
            follow_redirects=False,
        )
        assert fail_resp.status_code == 401

    hits_before_capture = len(upstream_hits)

    # 4th attempt silently diverts into Mirror WITHOUT touching upstream
    capture_resp = attacker_client.post(
        "/login",
        data={"username": "alice", "password": "bad-4"},
        headers=attacker_headers,
        follow_redirects=False,
    )
    assert capture_resp.status_code == 302
    assert capture_resp.headers["location"] == "/dashboard"
    assert len(upstream_hits) == hits_before_capture

    # Mirror attacker visiting /dashboard sees synthetic honeypot, NEVER the real upstream
    mirror_dash = attacker_client.get("/dashboard", headers=attacker_headers)
    assert mirror_dash.status_code == 200
    assert "REAL CLIENT UPSTREAM DASHBOARD" not in mirror_dash.text
    assert "backup_clientes_2026.csv" in mirror_dash.text

    # Mirror attacker probing /api/orders gets 404 and NEVER reaches upstream
    probed = attacker_client.get("/api/orders", headers=attacker_headers)
    assert probed.status_code == 404
    assert len(upstream_hits) == hits_before_capture


def test_reverse_proxy_handles_upstream_failure_and_username_parsing(tmp_path: Path) -> None:
    """Upstream network errors return 502 Bad Gateway; raw body parser handles JSON and form."""
    assert extract_username_from_raw_body("application/json", b'{"email": "bob@corp.io"}') == "bob@corp.io"
    assert extract_username_from_raw_body("application/x-www-form-urlencoded", b"username=carol&password=x") == "carol"
    assert extract_username_from_raw_body("application/json", b"{invalid") == ""
    assert extract_username_from_raw_body("text/plain", b"raw") == ""

    def down_handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("upstream down")

    settings = _proxy_settings(tmp_path)
    proxy = UpstreamProxy(settings=settings, transport=httpx.MockTransport(down_handler))
    client = TestClient(create_app(settings=settings, upstream_proxy=proxy))
    resp = client.get("/api/health-upstream")
    assert resp.status_code == 502
    assert resp.json()["detail"] == "Upstream service unavailable"

    # Proxy loop protection returns 508 Loop Detected
    loop_resp = client.get("/api/orders", headers={"X-Schrodinger-Proxy-Hop": "1"})
    assert loop_resp.status_code == 508

    # X-BlueTeam-Token and Connection-nominated hop-by-hop headers are never forwarded to upstream
    seen_headers: dict[str, str] = {}

    def header_inspector(request: httpx.Request) -> httpx.Response:
        seen_headers.update({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, text="ok")

    inspect_proxy = UpstreamProxy(settings=settings, transport=httpx.MockTransport(header_inspector))
    inspect_client = TestClient(create_app(settings=settings, upstream_proxy=inspect_proxy))
    inspect_client.get(
        "/api/check",
        headers={
            "X-BlueTeam-Token": "top-secret-soc-token",
            "Connection": "X-Custom-Hop",
            "X-Custom-Hop": "drop-me",
        },
    )
    assert "x-blueteam-token" not in seen_headers
    assert "x-custom-hop" not in seen_headers
    assert seen_headers.get("x-schrodinger-proxy-hop") == "1"


def test_soar_responder_dry_run_cloudflare_webhook_and_resilience(tmp_path: Path) -> None:
    """SoarResponder supports dry-run, Cloudflare WAF block, generic SOAR webhook, dedup, and errors."""
    event = {
        "event_type": "CANARY_TRIGGERED",
        "severity": "CRITICAL",
        "ip": "203.0.113.222",
        "session_id": "sess-soar-1",
        "username": "admin",
        "timestamp": "2026-12-23T18:00:00+00:00",
        "details": {"filename": "backup_clientes_2026.csv"},
    }

    cf_payload = build_cloudflare_block_payload(event)
    assert cf_payload["mode"] == "block"
    assert cf_payload["configuration"] == {"target": "ip", "value": "203.0.113.222"}

    soar_payload = build_soar_webhook_payload(event, dry_run=False)
    assert soar_payload["action"] == "block_ip"
    assert soar_payload["ip"] == "203.0.113.222"

    # 1. Dry-run mode logs intent without outbound HTTP calls
    dry_settings = _proxy_settings(tmp_path, soar_enabled=True, soar_dry_run=True)
    dry_responder = SoarResponder(settings=dry_settings)
    dry_result = asyncio.run(dry_responder.respond(event))
    assert dry_result["dry_run"] is True
    assert dry_result["ip"] == "203.0.113.222"

    # Duplicate within dedup window is suppressed
    assert asyncio.run(dry_responder.respond(event)) == {}

    # Non-matching event type or non-blockable IP is ignored
    assert dry_responder.should_trigger({**event, "event_type": "LOGIN_FAILED"}) is False
    assert dry_responder.should_trigger({**event, "ip": "unknown"}) is False

    # 2. Live mode calls Cloudflare Zone API and generic SOAR webhook with auth header
    calls: list[tuple[str, str, dict]] = []

    def soar_handler(request: httpx.Request) -> httpx.Response:
        calls.append(
            (
                str(request.url),
                request.headers.get("authorization", ""),
                json.loads(request.content.decode("utf-8")),
            )
        )
        return httpx.Response(200, json={"success": True})

    live_settings = _proxy_settings(
        tmp_path,
        soar_enabled=True,
        soar_dry_run=False,
        cloudflare_api_token="cf-test-token",
        cloudflare_zone_id="zone-999",
        soar_webhook_url="https://soar.example.test/hooks/block",
        soar_auth_header="Bearer soar-secret",
    )
    live_responder = SoarResponder(settings=live_settings, transport=httpx.MockTransport(soar_handler))
    live_result = asyncio.run(live_responder.respond(event))
    assert live_result["dry_run"] is False
    assert live_result["targets"] == {"cloudflare": True, "soar_webhook": True}
    assert len(calls) == 2
    assert any("zones/zone-999/firewall/access_rules/rules" in u and auth == "Bearer cf-test-token" for u, auth, _ in calls)
    assert any("soar.example.test/hooks/block" in u and auth == "Bearer soar-secret" for u, auth, _ in calls)

    # 3. Resilience on Cloudflare timeout / HTTP 500 + end-to-end canary trigger does not fail
    def flaky_handler(request: httpx.Request) -> httpx.Response:
        if "cloudflare" in str(request.url):
            raise httpx.ReadTimeout("cf timeout")
        return httpx.Response(500, text="err")

    flaky_responder = SoarResponder(settings=live_settings, transport=httpx.MockTransport(flaky_handler))
    flaky_res = asyncio.run(flaky_responder.respond(event))
    assert flaky_res["targets"] == {"cloudflare": False, "soar_webhook": False}

    app = create_app(
        settings=_proxy_settings(tmp_path, upstream_url="", soar_enabled=True, soar_dry_run=True),
        soar_responder=SoarResponder(
            settings=_proxy_settings(tmp_path, upstream_url="", soar_enabled=True, soar_dry_run=True)
        ),
    )
    client = TestClient(app)
    canary_resp = client.get(
        "/canary/deadbeefcafebabe12345678",
        headers={"X-Forwarded-For": "203.0.113.225", "User-Agent": "curl/8.8"},
    )
    assert canary_resp.status_code == 200
    soc = client.get("/blueteam/api/telemetry").json()
    assert soc["soar_enabled"] is True
    assert soc["soar_dry_run"] is True
