"""Anomaly and brute-force detector backed by pluggable StateStore."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.config import Settings
from app.state import (
    InMemoryStateStore,
    MirrorSession,
    RedisStateStore,
    StateStore,
    build_state_store,
)

__all__ = [
    "AnomalyDetector",
    "DetectionDecision",
    "InMemoryStateStore",
    "MirrorSession",
    "RedisStateStore",
    "StateStore",
    "build_state_store",
]


@dataclass(slots=True)
class DetectionDecision:
    """Outcome of evaluating an incoming login attempt."""

    activate_mirror: bool
    reason: str | None = None
    ip_failures: int = 0
    username_failures: int = 0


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
