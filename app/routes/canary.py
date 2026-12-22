"""Trap endpoint serving decoy files and recording CANARY_TRIGGERED alerts."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response

from app.auth import decode_access_token
from app.routes.dashboard import extract_token_from_request

router = APIRouter(tags=["canary"])


@router.get("/canary/{token_id}")
async def trigger_canary(token_id: str, request: Request) -> Response:
    """Serve realistic honeypot artifact while logging a critical forensic alert."""
    settings = request.app.state.settings
    deception = request.app.state.deception
    detector = request.app.state.detector
    forensics = request.app.state.forensics

    raw_jwt = extract_token_from_request(request)
    jwt_payload = decode_access_token(raw_jwt, settings) if raw_jwt else None

    canary = deception.get_canary(token_id)
    if canary is not None:
        detector.store.touch_mirror_session(canary.session_id, canary_triggered=True)
        forensics.log_event(
            event_type="CANARY_TRIGGERED",
            severity="CRITICAL",
            universe="mirror",
            request=request,
            username=canary.target_username,
            session_id=canary.session_id,
            details={
                "token_id": canary.token_id,
                "artifact_slug": canary.artifact_slug,
                "filename": canary.filename,
                "cookie_present": jwt_payload is not None,
            },
        )
        return Response(
            content=canary.content,
            media_type=canary.media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{canary.filename}"',
                "Cache-Control": "no-store",
            },
        )

    # Unregistered or externally replayed token probe: still alert Blue Team and return decoy
    session_id = str(jwt_payload.get("session_id")) if jwt_payload else None
    username = str(jwt_payload.get("sub")) if jwt_payload else None
    if session_id:
        detector.store.touch_mirror_session(session_id, canary_triggered=True)

    forensics.log_event(
        event_type="CANARY_TRIGGERED",
        severity="CRITICAL",
        universe="mirror",
        request=request,
        username=username,
        session_id=session_id,
        details={
            "token_id": token_id,
            "artifact_slug": "unregistered_canary_probe",
            "filename": "vault_export.txt",
            "cookie_present": jwt_payload is not None,
        },
    )
    fallback_body = (
        "# INTERNAL VAULT SNAPSHOT\n"
        f"# snapshot_ref={token_id}\n"
        "status=archived_encrypted\n"
    )
    return Response(
        content=fallback_body,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="vault_export.txt"',
            "Cache-Control": "no-store",
        },
    )
