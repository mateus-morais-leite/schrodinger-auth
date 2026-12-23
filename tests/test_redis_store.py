"""Tests for RedisStateStore, multi-worker state sharing, and /health endpoint."""

from __future__ import annotations

import re
import time
from pathlib import Path

import fakeredis
import pytest
from fastapi.testclient import TestClient

from app.auth import decode_access_token
from app.config import Settings
from app.main import create_app
from app.state import (
    InMemoryStateStore,
    MirrorSession,
    RedisStateStore,
    build_state_store,
)


def _make_redis_store() -> tuple[fakeredis.FakeServer, RedisStateStore]:
    server = fakeredis.FakeServer()
    client = fakeredis.FakeRedis(server=server, decode_responses=True)
    return server, RedisStateStore(client=client, key_prefix="test_schrodinger")


def test_redis_store_sliding_window_failures_and_reset() -> None:
    """Sliding-window failure counts prune expired attempts and clear on reset."""
    _, store = _make_redis_store()
    base_time = 1_700_000_000.0

    assert store.record_failure("203.0.113.10", "admin", now=base_time, window_seconds=60) == (1, 1)
    assert store.record_failure("203.0.113.10", "admin", now=base_time + 10, window_seconds=60) == (2, 2)
    assert store.record_failure("203.0.113.10", "root", now=base_time + 20, window_seconds=60) == (3, 1)

    # At base_time + 65, the first failure (base_time) falls outside the 60s window
    assert store.get_failure_counts("203.0.113.10", "admin", now=base_time + 65, window_seconds=60) == (2, 1)

    store.clear_ip_failures("203.0.113.10")
    assert store.get_failure_counts("203.0.113.10", "admin", now=base_time + 65, window_seconds=60) == (0, 1)


def test_redis_store_mirror_sessions_touch_and_expiration() -> None:
    """Mirror sessions persist in Redis, increment counters, and expire cleanly."""
    _, store = _make_redis_store()
    now = time.time()

    active = MirrorSession(
        session_id="sess-active",
        ip="198.51.100.1",
        username="admin",
        user_agent="Mozilla/5.0",
        capture_reason="brute_force_threshold_exceeded:3_failures",
        created_at="2026-12-23T10:00:00+00:00",
        last_seen_at="2026-12-23T10:00:00+00:00",
        expires_at_epoch=now + 600,
    )
    expired = MirrorSession(
        session_id="sess-expired",
        ip="198.51.100.2",
        username="guest",
        user_agent="curl/8.7",
        capture_reason="suspicious_user_agent:curl",
        created_at="2026-12-23T09:00:00+00:00",
        last_seen_at="2026-12-23T09:00:00+00:00",
        expires_at_epoch=now - 10,
    )

    store.register_mirror_session(active)
    store.register_mirror_session(expired)
    store.touch_mirror_session("sess-active", canary_triggered=True)
    store.touch_mirror_session("sess-active", canary_triggered=False)

    sessions = store.list_active_mirror_sessions(now=now)
    assert len(sessions) == 1
    assert sessions[0].session_id == "sess-active"
    assert sessions[0].actions_count == 2
    assert sessions[0].canary_triggers == 1


def test_redis_store_canary_persistence() -> None:
    """Canary token payloads round-trip cleanly through Redis."""
    _, store = _make_redis_store()
    payload = {
        "token_id": "abc123def456",
        "session_id": "sess-1",
        "filename": "backup_clientes_2026.csv",
    }
    store.save_canary("abc123def456", payload, ttl_seconds=300)
    assert store.get_canary("abc123def456") == payload
    assert store.get_canary("missing-token") is None
    assert store.ping() is True


def test_multi_worker_shared_redis_capture_and_canary_resolution(tmp_path: Path) -> None:
    """Two independent FastAPI app instances share brute-force state, sessions, and canaries via Redis."""
    server = fakeredis.FakeServer()
    worker1_store = RedisStateStore(
        client=fakeredis.FakeRedis(server=server, decode_responses=True),
        key_prefix="multiworker",
    )
    worker2_store = RedisStateStore(
        client=fakeredis.FakeRedis(server=server, decode_responses=True),
        key_prefix="multiworker",
    )

    shared_settings = Settings(
        secret_key="shared-multi-worker-secret-key-at-least-32-bytes-long",
        max_failed_attempts=3,
        detection_window_seconds=300,
        state_backend="redis",
        forensics_log_path=tmp_path / "multiworker_forensics.jsonl",
    )

    worker1 = TestClient(create_app(settings=shared_settings, state_store=worker1_store))
    worker2 = TestClient(create_app(settings=shared_settings, state_store=worker2_store))

    attacker_headers = {"X-Forwarded-For": "203.0.113.88", "User-Agent": "Mozilla/5.0"}

    # Worker 1 absorbs 3 failed login attempts
    for attempt in range(1, 4):
        resp = worker1.post(
            "/login",
            data={"username": "admin", "password": f"bad-{attempt}"},
            headers=attacker_headers,
            follow_redirects=False,
        )
        assert resp.status_code == 401

    # Worker 2 receives the 4th attempt and immediately captures into Mirror Universe
    capture = worker2.post(
        "/login",
        data={"username": "admin", "password": "bad-4"},
        headers=attacker_headers,
        follow_redirects=False,
    )
    assert capture.status_code == 302
    token = capture.cookies[shared_settings.cookie_name]
    payload = decode_access_token(token, shared_settings)
    assert payload is not None
    assert payload["universe"] == "mirror"

    # Worker 1 renders the Mirror Dashboard and registers Canary Tokens in Redis
    worker1.cookies.set(shared_settings.cookie_name, token)
    dash = worker1.get("/dashboard", headers=attacker_headers)
    assert dash.status_code == 200
    canary_urls = re.findall(r'href="(/canary/[a-f0-9]+)"', dash.text)
    assert len(canary_urls) >= 1

    # Worker 2 serves the Canary Token registered by Worker 1
    worker2.cookies.set(shared_settings.cookie_name, token)
    canary_resp = worker2.get(canary_urls[0], headers=attacker_headers)
    assert canary_resp.status_code == 200
    assert "backup_clientes_2026.csv" in canary_resp.headers.get("content-disposition", "")

    # Worker 1 Blue Team telemetry reflects the active session and canary trigger recorded by Worker 2
    soc = worker1.get("/blueteam/api/telemetry")
    assert soc.status_code == 200
    soc_data = soc.json()
    assert soc_data["state_backend"] == "redis"
    assert soc_data["active_sessions_count"] == 1
    assert soc_data["active_sessions"][0]["canary_triggers"] == 1


def test_health_endpoint_and_state_store_factory(tmp_path: Path) -> None:
    """/health reports backend health and build_state_store validates STATE_BACKEND."""
    mem_settings = Settings(
        secret_key="health-test-secret-key-32-bytes-minimum-length",
        state_backend="memory",
        forensics_log_path=tmp_path / "health.jsonl",
    )
    assert isinstance(build_state_store(mem_settings), InMemoryStateStore)

    client = TestClient(create_app(settings=mem_settings))
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["state_backend"] == "memory"

    _, redis_store = _make_redis_store()
    redis_client = TestClient(create_app(settings=mem_settings, state_store=redis_store))
    redis_resp = redis_client.get("/health")
    assert redis_resp.status_code == 200
    assert redis_resp.json()["state_backend"] == "redis"

    invalid_settings = Settings(
        secret_key="invalid-backend-test-key-32-bytes-minimum",
        state_backend="sqlite",
    )
    with pytest.raises(ValueError, match="Unsupported STATE_BACKEND"):
        build_state_store(invalid_settings)
