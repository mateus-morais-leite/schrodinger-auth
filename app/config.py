"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
_EPHEMERAL_DEV_SECRET = secrets.token_hex(32)


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    items = tuple(part.strip().lower() for part in value.split(",") if part.strip())
    return items


@dataclass(slots=True)
class Settings:
    """Runtime configuration for Schrödinger-Auth."""

    secret_key: str
    jwt_algorithm: str = "HS256"
    jwt_ttl_seconds: int = 3600
    cookie_name: str = "schrodinger_session"
    cookie_secure: bool = False

    admin_username: str = "admin"
    admin_password: str = "Admin@2026"

    max_failed_attempts: int = 3
    detection_window_seconds: int = 300
    suspicious_user_agents: tuple[str, ...] = (
        "sqlmap",
        "hydra",
        "nikto",
        "gobuster",
        "dirbuster",
        "wfuzz",
        "nmap",
        "masscan",
        "curl",
    )

    blueteam_token: str = ""
    blueteam_local_only: bool = True

    state_backend: str = "memory"
    redis_url: str = "redis://localhost:6379/0"
    redis_key_prefix: str = "schrodinger"
    canary_ttl_seconds: int = 86400

    tarpit_enabled: bool = True
    tarpit_base_delay_seconds: float = 0.2
    tarpit_step_seconds: float = 0.3
    tarpit_max_delay_seconds: float = 5.0

    alerts_enabled: bool = False
    alert_min_severity: str = "HIGH"
    alert_timeout_seconds: float = 3.0
    alert_dedup_seconds: int = 30
    discord_webhook_url: str = ""
    slack_webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

    public_base_url: str = "http://127.0.0.1:8000"
    upstream_url: str = ""
    upstream_timeout_seconds: float = 10.0

    soar_enabled: bool = False
    soar_dry_run: bool = True
    soar_trigger_events: tuple[str, ...] = ("CANARY_TRIGGERED",)
    soar_timeout_seconds: float = 3.0
    soar_dedup_seconds: int = 300
    soar_webhook_url: str = ""
    soar_auth_header: str = ""
    cloudflare_api_token: str = ""
    cloudflare_zone_id: str = ""
    cloudflare_account_id: str = ""

    forensics_log_path: Path = BASE_DIR / "logs" / "forensics.jsonl"


def load_settings() -> Settings:
    """Load settings from environment variables with safe local-dev defaults."""
    raw_log_path = os.getenv("FORENSICS_LOG_PATH", "logs/forensics.jsonl")
    log_path = Path(raw_log_path)
    if not log_path.is_absolute():
        log_path = BASE_DIR / log_path

    return Settings(
        secret_key=os.getenv("SECRET_KEY") or _EPHEMERAL_DEV_SECRET,
        jwt_algorithm=os.getenv("JWT_ALGORITHM", "HS256"),
        jwt_ttl_seconds=int(os.getenv("JWT_TTL_SECONDS", "3600")),
        cookie_name=os.getenv("SESSION_COOKIE_NAME", "schrodinger_session"),
        cookie_secure=_parse_bool(os.getenv("COOKIE_SECURE"), default=False),
        admin_username=os.getenv("ADMIN_USERNAME", "admin"),
        admin_password=os.getenv("ADMIN_PASSWORD", "Admin@2026"),
        max_failed_attempts=int(os.getenv("MAX_FAILED_ATTEMPTS", "3")),
        detection_window_seconds=int(os.getenv("DETECTION_WINDOW_SECONDS", "300")),
        suspicious_user_agents=_parse_csv(
            os.getenv("SUSPICIOUS_USER_AGENTS"),
            (
                "sqlmap",
                "hydra",
                "nikto",
                "gobuster",
                "dirbuster",
                "wfuzz",
                "nmap",
                "masscan",
                "curl",
            ),
        ),
        blueteam_token=os.getenv("BLUETEAM_TOKEN", ""),
        blueteam_local_only=_parse_bool(os.getenv("BLUETEAM_LOCAL_ONLY"), default=True),
        state_backend=os.getenv("STATE_BACKEND", "memory").strip().lower(),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        redis_key_prefix=os.getenv("REDIS_KEY_PREFIX", "schrodinger"),
        canary_ttl_seconds=int(os.getenv("CANARY_TTL_SECONDS", "86400")),
        tarpit_enabled=_parse_bool(os.getenv("TARPIT_ENABLED"), default=True),
        tarpit_base_delay_seconds=float(os.getenv("TARPIT_BASE_DELAY_SECONDS", "0.2")),
        tarpit_step_seconds=float(os.getenv("TARPIT_STEP_SECONDS", "0.3")),
        tarpit_max_delay_seconds=float(os.getenv("TARPIT_MAX_DELAY_SECONDS", "5.0")),
        alerts_enabled=_parse_bool(os.getenv("ALERTS_ENABLED"), default=False),
        alert_min_severity=os.getenv("ALERT_MIN_SEVERITY", "HIGH").strip().upper(),
        alert_timeout_seconds=float(os.getenv("ALERT_TIMEOUT_SECONDS", "3.0")),
        alert_dedup_seconds=int(os.getenv("ALERT_DEDUP_SECONDS", "30")),
        discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", "").strip(),
        slack_webhook_url=os.getenv("SLACK_WEBHOOK_URL", "").strip(),
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        public_base_url=os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8000").strip().rstrip("/"),
        upstream_url=os.getenv("UPSTREAM_URL", "").strip().rstrip("/"),
        upstream_timeout_seconds=float(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "10.0")),
        soar_enabled=_parse_bool(os.getenv("SOAR_ENABLED"), default=False),
        soar_dry_run=_parse_bool(os.getenv("SOAR_DRY_RUN"), default=True),
        soar_trigger_events=tuple(
            item.upper()
            for item in _parse_csv(os.getenv("SOAR_TRIGGER_EVENTS"), ("canary_triggered",))
        ),
        soar_timeout_seconds=float(os.getenv("SOAR_TIMEOUT_SECONDS", "3.0")),
        soar_dedup_seconds=int(os.getenv("SOAR_DEDUP_SECONDS", "300")),
        soar_webhook_url=os.getenv("SOAR_WEBHOOK_URL", "").strip(),
        soar_auth_header=os.getenv("SOAR_AUTH_HEADER", "").strip(),
        cloudflare_api_token=os.getenv("CLOUDFLARE_API_TOKEN", "").strip(),
        cloudflare_zone_id=os.getenv("CLOUDFLARE_ZONE_ID", "").strip(),
        cloudflare_account_id=os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip(),
        forensics_log_path=log_path,
    )
