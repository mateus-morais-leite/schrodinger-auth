"""Anomaly and brute-force detector with pluggable state store abstraction."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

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


@dataclass(slots=True)
class DetectionDecision:
    """Outcome of evaluating an incoming login attempt."""

    activate_mirror: bool
    reason: str | None = None
    ip_failures: int = 0
    username_failures: int = 0


class StateStore(Protocol):
    """Abstract state backend interface (replaceable with Redis in production)."""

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

    def touch_mirror_session(self, session_id: str, canary_triggered: bool = False) -> None:
        """Update activity counters and last_seen timestamp on a mirror session."""
        ...

    def list_active_mirror_sessions(self, now: float | None = None) -> list[MirrorSession]:
        """Return all currently non-expired mirror sessions."""
        ...


class InMemoryStateStore:
    """Thread-safe in-memory sliding-window store for MVP deployments."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ip_failures: dict[str, list[float]] = {}
        self._user_failures: dict[str, list[float]] = {}
        self._mirror_sessions: dict[str, MirrorSession] = {}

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


@dataclass(slots=True)
class AnomalyDetector:
    """Evaluates authentication requests and tracks captured Mirror sessions."""

    settings: Settings
    store: StateStore = field(default_factory=InMemoryStateStore)

    def match_suspicious_user_agent(self, user_agent: str) -> str | None:
        """Return the matched suspicious signature if User-Agent looks automated."""
        if not user_agent:
            return None
        lowered = user_agent.lower()
        for signature in self.settings.suspicious_user_agents:
            if signature and signature in lowered:
                return signature
        return None

    def evaluate_pre_auth(self, ip: str, username: str, user_agent: str) -> DetectionDecision:
        """Decide whether this login request should be diverted into Mirror Mode.

        Capture triggers when:
        1. The client IP has already accumulated >= MAX_FAILED_ATTEMPTS within the window, OR
        2. The User-Agent matches known offensive/automation tooling signatures.
        """
        now = time.time()
        ip_failures, user_failures = self.store.get_failure_counts(
            ip=ip,
            username=username,
            now=now,
            window_seconds=self.settings.detection_window_seconds,
        )

        matched_ua = self.match_suspicious_user_agent(user_agent)
        if matched_ua is not None:
            return DetectionDecision(
                activate_mirror=True,
                reason=f"suspicious_user_agent:{matched_ua}",
                ip_failures=ip_failures,
                username_failures=user_failures,
            )

        if ip_failures >= self.settings.max_failed_attempts:
            return DetectionDecision(
                activate_mirror=True,
                reason=f"brute_force_threshold_exceeded:{ip_failures}_failures",
                ip_failures=ip_failures,
                username_failures=user_failures,
            )

        return DetectionDecision(
            activate_mirror=False,
            reason=None,
            ip_failures=ip_failures,
            username_failures=user_failures,
        )

    def record_failed_attempt(self, ip: str, username: str) -> tuple[int, int]:
        """Record an unsuccessful login attempt for IP and username."""
        return self.store.record_failure(
            ip=ip,
            username=username,
            now=time.time(),
            window_seconds=self.settings.detection_window_seconds,
        )

    def reset_ip(self, ip: str) -> None:
        """Clear accumulated failures for an IP following a valid real login."""
        self.store.clear_ip_failures(ip)

    def create_mirror_session(
        self,
        session_id: str,
        ip: str,
        username: str,
        user_agent: str,
        capture_reason: str,
    ) -> MirrorSession:
        """Register a newly captured attacker session."""
        now_epoch = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        session = MirrorSession(
            session_id=session_id,
            ip=ip,
            username=username,
            user_agent=user_agent,
            capture_reason=capture_reason,
            created_at=now_iso,
            last_seen_at=now_iso,
            expires_at_epoch=now_epoch + self.settings.jwt_ttl_seconds,
        )
        self.store.register_mirror_session(session)
        return session
