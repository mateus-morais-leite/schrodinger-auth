"""Pluggable state store backends (In-Memory and Redis) for multi-worker deployments."""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

from app.config import Settings


@dataclass(slots=True)
class MirrorSession:
    """Metadata for an active captured attacker session in the Mirror Universe."""

    session_id: str
    ip: str
    username: str
    user_agent: str
    capture_reason: str
    created_at: str
    last_seen_at: str
    expires_at_epoch: float
    actions_count: int = 0
    canary_triggers: int = 0


class StateStore(Protocol):
    """Abstract state backend interface supporting single-node and distributed Redis deployments."""

    backend_name: str

    def record_failure(self, ip: str, username: str, now: float, window_seconds: int) -> tuple[int, int]:
        """Record a failed attempt and return (ip_failure_count, username_failure_count)."""
        ...

    def get_failure_counts(self, ip: str, username: str, now: float, window_seconds: int) -> tuple[int, int]:
        """Return active failure counts within the sliding window for (ip, username)."""
        ...

    def clear_ip_failures(self, ip: str) -> None:
        """Reset failures for an IP after a legitimate login prior to capture."""
        ...

    def register_mirror_session(self, session: MirrorSession) -> None:
        """Persist or update an active mirror session."""
        ...

    def get_mirror_session(self, session_id: str) -> MirrorSession | None:
        """Retrieve an active mirror session by ID, or None if missing/expired."""
        ...

    def touch_mirror_session(self, session_id: str, canary_triggered: bool = False) -> None:
        """Update activity counters and last_seen timestamp on a mirror session."""
        ...

    def list_active_mirror_sessions(self, now: float | None = None) -> list[MirrorSession]:
        """Return all currently non-expired mirror sessions."""
        ...

    def save_canary(self, token_id: str, payload: dict[str, str], ttl_seconds: int) -> None:
        """Persist a Canary Token record so any worker can serve and track it."""
        ...

    def get_canary(self, token_id: str) -> dict[str, str] | None:
        """Retrieve a previously registered Canary Token record by token_id."""
        ...

    def ping(self) -> bool:
        """Check whether the state backend is reachable and healthy."""
        ...


class InMemoryStateStore:
    """Thread-safe in-memory sliding-window store for single-process deployments."""

    backend_name: str = "memory"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ip_failures: dict[str, list[float]] = {}
        self._user_failures: dict[str, list[float]] = {}
        self._mirror_sessions: dict[str, MirrorSession] = {}
        self._canaries: dict[str, tuple[dict[str, str], float]] = {}

    @staticmethod
    def _prune(timestamps: list[float], cutoff: float) -> list[float]:
        return [ts for ts in timestamps if ts >= cutoff]

    def get_failure_counts(self, ip: str, username: str, now: float, window_seconds: int) -> tuple[int, int]:
        cutoff = now - window_seconds
        with self._lock:
            ip_list = self._prune(self._ip_failures.get(ip, []), cutoff)
            user_list = self._prune(self._user_failures.get(username, []), cutoff)
            if ip_list:
                self._ip_failures[ip] = ip_list
            else:
                self._ip_failures.pop(ip, None)
            if user_list:
                self._user_failures[username] = user_list
            else:
                self._user_failures.pop(username, None)
            return len(ip_list), len(user_list)

    def record_failure(self, ip: str, username: str, now: float, window_seconds: int) -> tuple[int, int]:
        cutoff = now - window_seconds
        with self._lock:
            ip_list = self._prune(self._ip_failures.get(ip, []), cutoff)
            ip_list.append(now)
            self._ip_failures[ip] = ip_list

            user_list = self._prune(self._user_failures.get(username, []), cutoff)
            user_list.append(now)
            self._user_failures[username] = user_list

            return len(ip_list), len(user_list)

    def clear_ip_failures(self, ip: str) -> None:
        with self._lock:
            self._ip_failures.pop(ip, None)

    def register_mirror_session(self, session: MirrorSession) -> None:
        with self._lock:
            self._mirror_sessions[session.session_id] = session

    def get_mirror_session(self, session_id: str) -> MirrorSession | None:
        now = time.time()
        with self._lock:
            session = self._mirror_sessions.get(session_id)
            if session is None:
                return None
            if session.expires_at_epoch <= now:
                self._mirror_sessions.pop(session_id, None)
                return None
            return session

    def touch_mirror_session(self, session_id: str, canary_triggered: bool = False) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            session = self._mirror_sessions.get(session_id)
            if session is not None:
                session.last_seen_at = now_iso
                session.actions_count += 1
                if canary_triggered:
                    session.canary_triggers += 1

    def list_active_mirror_sessions(self, now: float | None = None) -> list[MirrorSession]:
        current = now if now is not None else time.time()
        with self._lock:
            expired = [
                sid for sid, sess in self._mirror_sessions.items() if sess.expires_at_epoch <= current
            ]
            for sid in expired:
                self._mirror_sessions.pop(sid, None)
            sessions = list(self._mirror_sessions.values())
        sessions.sort(key=lambda s: s.last_seen_at, reverse=True)
        return sessions

    def save_canary(self, token_id: str, payload: dict[str, str], ttl_seconds: int) -> None:
        expires_at = time.time() + max(1, int(ttl_seconds))
        with self._lock:
            self._canaries[token_id] = (dict(payload), expires_at)

    def get_canary(self, token_id: str) -> dict[str, str] | None:
        now = time.time()
        with self._lock:
            entry = self._canaries.get(token_id)
            if entry is None:
                return None
            payload, expires_at = entry
            if expires_at <= now:
                self._canaries.pop(token_id, None)
                return None
            return dict(payload)

    def ping(self) -> bool:
        return True


class RedisStateStore:
    """Distributed Redis-backed state store for multi-worker production deployments."""

    backend_name: str = "redis"

    def __init__(self, client: Any, key_prefix: str = "schrodinger") -> None:
        self._client = client
        self._prefix = key_prefix.rstrip(":") or "schrodinger"

    @classmethod
    def from_url(
        cls,
        redis_url: str,
        key_prefix: str = "schrodinger",
        socket_timeout: float = 2.0,
    ) -> RedisStateStore:
        """Create a RedisStateStore connected to a Redis URL."""
        import redis

        client = redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=socket_timeout,
            socket_timeout=socket_timeout,
        )
        return cls(client=client, key_prefix=key_prefix)

    @staticmethod
    def _decode(value: Any) -> str:
        if isinstance(value, bytes):
            return value.decode("utf-8")
        return str(value)

    def _ip_key(self, ip: str) -> str:
        return f"{self._prefix}:fail:ip:{ip}"

    def _user_key(self, username: str) -> str:
        return f"{self._prefix}:fail:user:{username}"

    def _sessions_index_key(self) -> str:
        return f"{self._prefix}:mirror:sessions"

    def _session_key(self, session_id: str) -> str:
        return f"{self._prefix}:mirror:session:{session_id}"

    def _canary_key(self, token_id: str) -> str:
        return f"{self._prefix}:canary:{token_id}"

    def get_failure_counts(self, ip: str, username: str, now: float, window_seconds: int) -> tuple[int, int]:
        cutoff_exclusive = f"({now - window_seconds}"
        ip_key = self._ip_key(ip)
        user_key = self._user_key(username)

        pipe = self._client.pipeline()
        pipe.zremrangebyscore(ip_key, "-inf", cutoff_exclusive)
        pipe.zcard(ip_key)
        pipe.zremrangebyscore(user_key, "-inf", cutoff_exclusive)
        pipe.zcard(user_key)
        results = pipe.execute()

        return int(results[1]), int(results[3])

    def record_failure(self, ip: str, username: str, now: float, window_seconds: int) -> tuple[int, int]:
        cutoff_exclusive = f"({now - window_seconds}"
        ttl = max(1, int(window_seconds) + 60)
        ip_key = self._ip_key(ip)
        user_key = self._user_key(username)
        ip_member = f"{now:.6f}:{uuid.uuid4().hex[:8]}"
        user_member = f"{now:.6f}:{uuid.uuid4().hex[:8]}"

        pipe = self._client.pipeline()
        pipe.zremrangebyscore(ip_key, "-inf", cutoff_exclusive)
        pipe.zadd(ip_key, {ip_member: now})
        pipe.expire(ip_key, ttl)
        pipe.zcard(ip_key)
        pipe.zremrangebyscore(user_key, "-inf", cutoff_exclusive)
        pipe.zadd(user_key, {user_member: now})
        pipe.expire(user_key, ttl)
        pipe.zcard(user_key)
        results = pipe.execute()

        return int(results[3]), int(results[7])

    def clear_ip_failures(self, ip: str) -> None:
        self._client.delete(self._ip_key(ip))

    def register_mirror_session(self, session: MirrorSession) -> None:
        session_key = self._session_key(session.session_id)
        ttl = max(1, int(session.expires_at_epoch - time.time()) + 60)
        mapping = {
            "session_id": session.session_id,
            "ip": session.ip,
            "username": session.username,
            "user_agent": session.user_agent,
            "capture_reason": session.capture_reason,
            "created_at": session.created_at,
            "last_seen_at": session.last_seen_at,
            "expires_at_epoch": str(session.expires_at_epoch),
            "actions_count": str(session.actions_count),
            "canary_triggers": str(session.canary_triggers),
        }

        pipe = self._client.pipeline()
        pipe.hset(session_key, mapping=mapping)
        pipe.expire(session_key, ttl)
        pipe.zadd(self._sessions_index_key(), {session.session_id: session.expires_at_epoch})
        pipe.execute()

    def get_mirror_session(self, session_id: str) -> MirrorSession | None:
        raw_data = self._client.hgetall(self._session_key(session_id))
        if not raw_data:
            return None
        data = {self._decode(k): self._decode(v) for k, v in raw_data.items()}
        expires_at = float(data.get("expires_at_epoch", "0"))
        if expires_at <= time.time():
            return None
        return MirrorSession(
            session_id=data["session_id"],
            ip=data["ip"],
            username=data["username"],
            user_agent=data.get("user_agent", ""),
            capture_reason=data.get("capture_reason", ""),
            created_at=data.get("created_at", ""),
            last_seen_at=data.get("last_seen_at", ""),
            expires_at_epoch=expires_at,
            actions_count=int(data.get("actions_count", "0")),
            canary_triggers=int(data.get("canary_triggers", "0")),
        )

    def touch_mirror_session(self, session_id: str, canary_triggered: bool = False) -> None:
        session_key = self._session_key(session_id)
        if not self._client.exists(session_key):
            return

        now_iso = datetime.now(timezone.utc).isoformat()
        pipe = self._client.pipeline()
        pipe.hset(session_key, "last_seen_at", now_iso)
        pipe.hincrby(session_key, "actions_count", 1)
        if canary_triggered:
            pipe.hincrby(session_key, "canary_triggers", 1)
        pipe.execute()

    def list_active_mirror_sessions(self, now: float | None = None) -> list[MirrorSession]:
        current = now if now is not None else time.time()
        index_key = self._sessions_index_key()

        self._client.zremrangebyscore(index_key, "-inf", current)
        raw_ids = self._client.zrange(index_key, 0, -1)
        if not raw_ids:
            return []

        session_ids = [self._decode(sid) for sid in raw_ids]
        pipe = self._client.pipeline()
        for sid in session_ids:
            pipe.hgetall(self._session_key(sid))
        raw_hashes = pipe.execute()

        sessions: list[MirrorSession] = []
        stale_ids: list[str] = []
        for sid, raw_data in zip(session_ids, raw_hashes):
            if not raw_data:
                stale_ids.append(sid)
                continue
            data = {self._decode(k): self._decode(v) for k, v in raw_data.items()}
            expires_at = float(data.get("expires_at_epoch", "0"))
            if expires_at <= current:
                stale_ids.append(sid)
                continue
            sessions.append(
                MirrorSession(
                    session_id=data["session_id"],
                    ip=data["ip"],
                    username=data["username"],
                    user_agent=data.get("user_agent", ""),
                    capture_reason=data.get("capture_reason", ""),
                    created_at=data.get("created_at", ""),
                    last_seen_at=data.get("last_seen_at", ""),
                    expires_at_epoch=expires_at,
                    actions_count=int(data.get("actions_count", "0")),
                    canary_triggers=int(data.get("canary_triggers", "0")),
                )
            )

        if stale_ids:
            self._client.zrem(index_key, *stale_ids)

        sessions.sort(key=lambda s: s.last_seen_at, reverse=True)
        return sessions

    def save_canary(self, token_id: str, payload: dict[str, str], ttl_seconds: int) -> None:
        self._client.set(
            self._canary_key(token_id),
            json.dumps(payload, ensure_ascii=False),
            ex=max(1, int(ttl_seconds)),
        )

    def get_canary(self, token_id: str) -> dict[str, str] | None:
        raw = self._client.get(self._canary_key(token_id))
        if raw is None:
            return None
        return json.loads(self._decode(raw))

    def ping(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False


def build_state_store(settings: Settings) -> StateStore:
    """Instantiate the configured state backend ('memory' or 'redis')."""
    backend = settings.state_backend.strip().lower()
    if backend == "memory":
        return InMemoryStateStore()
    if backend == "redis":
        return RedisStateStore.from_url(
            redis_url=settings.redis_url,
            key_prefix=settings.redis_key_prefix,
        )
    raise ValueError(
        f"Unsupported STATE_BACKEND: {settings.state_backend!r}. Expected 'memory' or 'redis'."
    )
