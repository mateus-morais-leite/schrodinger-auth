"""Dual-universe JWT issuance, validation, and constant-time credential check."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from uuid import uuid4

import jwt
from fastapi import Response

from app.config import Settings

Universe = Literal["real", "mirror"]


def verify_credentials(username: str, password: str, settings: Settings) -> bool:
    """Validate credentials in constant time to prevent timing side-channels."""
    user_ok = secrets.compare_digest(username.encode("utf-8"), settings.admin_username.encode("utf-8"))
    pass_ok = secrets.compare_digest(password.encode("utf-8"), settings.admin_password.encode("utf-8"))
    return user_ok and pass_ok


def create_access_token(
    username: str,
    universe: Universe,
    settings: Settings,
    session_id: str | None = None,
) -> tuple[str, str | None]:
    """Issue a signed HS256 JWT for either the 'real' or 'mirror' universe.

    Returns a tuple of (encoded_jwt, session_id).
    """
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=settings.jwt_ttl_seconds)

    payload: dict[str, Any] = {
        "sub": username,
        "universe": universe,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }

    resolved_session_id: str | None = None
    if universe == "mirror":
        resolved_session_id = session_id or str(uuid4())
        payload["session_id"] = resolved_session_id

    token = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return token, resolved_session_id


def decode_access_token(token: str, settings: Settings) -> dict[str, Any] | None:
    """Validate and decode a session JWT. Returns None if invalid or expired."""
    if not token:
        return None
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "universe", "exp"]},
        )
    except jwt.PyJWTError:
        return None

    universe = payload.get("universe")
    if universe not in {"real", "mirror"}:
        return None
    if universe == "mirror" and not payload.get("session_id"):
        return None
    return payload


def set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    """Attach the signed JWT session cookie with hardened security attributes."""
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.jwt_ttl_seconds,
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    """Remove the JWT session cookie using matching path and security attributes."""
    response.delete_cookie(
        key=settings.cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
