"""In-memory one-time pairing service and bearer-session issuance."""

from __future__ import annotations

import hashlib
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from tokentrace.domain.errors import AuthenticationError, PairingError
from tokentrace.infrastructure.persistence.repositories import PairingSessionRepository

PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def hash_bearer_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _normalize_code(raw: str) -> str:
    return "".join(ch for ch in (raw or "").strip().upper() if ch.isalnum())


@dataclass
class _ActivePairingChallenge:
    code_normalized: str
    display_code: str
    expires_at: datetime
    attempts_remaining: int
    consumed: bool = False


class PairingService:
    """Manages ephemeral in-memory pairing codes and hashed SQLite bearer sessions."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        extension_id: str,
        pairing_ttl_seconds: int = 180,
        pairing_max_attempts: int = 5,
        session_ttl_seconds: int = 8 * 60 * 60,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._extension_id = extension_id
        self._pairing_ttl_seconds = pairing_ttl_seconds
        self._pairing_max_attempts = pairing_max_attempts
        self._session_ttl_seconds = session_ttl_seconds
        self._now = now_fn or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._challenge: _ActivePairingChallenge | None = None

    def issue_pairing_code(self) -> tuple[str, datetime]:
        """Generate a single-use, short-lived pairing code stored strictly in memory."""
        raw = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(8))
        display = f"{raw[:4]}-{raw[4:]}"
        now = self._now()
        expires_at = now + timedelta(seconds=self._pairing_ttl_seconds)
        with self._lock:
            self._challenge = _ActivePairingChallenge(
                code_normalized=raw,
                display_code=display,
                expires_at=expires_at,
                attempts_remaining=self._pairing_max_attempts,
                consumed=False,
            )
        return display, expires_at

    def has_active_challenge(self) -> bool:
        now = self._now()
        with self._lock:
            ch = self._challenge
            return bool(ch and not ch.consumed and ch.attempts_remaining > 0 and now < ch.expires_at)

    def pair(self, submitted_code: str, *, extension_id: str) -> dict[str, str]:
        """Validate one-time pairing code and create a persistent hashed bearer session."""
        if extension_id != self._extension_id:
            raise PairingError("extension_mismatch", "Extension identity does not match companion configuration.", 403)

        normalized_input = _normalize_code(submitted_code)
        if not normalized_input:
            raise PairingError("invalid_pairing_code", "Pairing code is required.", 400)

        now = self._now()
        with self._lock:
            ch = self._challenge
            if ch is None:
                raise PairingError("pairing_unavailable", "No active pairing challenge is available.", 400)
            if ch.consumed:
                raise PairingError("pairing_consumed", "Pairing code has already been used.", 409)
            if now >= ch.expires_at:
                ch.consumed = True
                raise PairingError("pairing_expired", "Pairing code has expired. Restart or reissue a code.", 400)
            if ch.attempts_remaining <= 0:
                ch.consumed = True
                raise PairingError("pairing_locked", "Maximum pairing attempts exceeded.", 429)

            matched = secrets.compare_digest(normalized_input, ch.code_normalized)
            if not matched:
                ch.attempts_remaining -= 1
                if ch.attempts_remaining <= 0:
                    ch.consumed = True
                    raise PairingError("pairing_locked", "Maximum pairing attempts exceeded.", 429)
                raise PairingError("invalid_pairing_code", "Invalid pairing code.", 401)

            ch.consumed = True

        token = secrets.token_urlsafe(32)
        digest = hash_bearer_token(token)
        session_id = str(uuid4())
        expires_at = now + timedelta(seconds=self._session_ttl_seconds)

        with self._session_factory() as db:
            try:
                PairingSessionRepository.create_session(
                    db,
                    session_id=session_id,
                    extension_id=self._extension_id,
                    token_digest=digest,
                    created_at=now,
                    expires_at=expires_at,
                )
                db.commit()
            except Exception:
                db.rollback()
                raise

        return {
            "session_id": session_id,
            "access_token": token,
            "token_type": "bearer",
            "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        }

    def authenticate_bearer(self, token: str, *, extension_id: str | None = None) -> dict[str, object]:
        if not token or not isinstance(token, str):
            raise AuthenticationError("missing_token", "Bearer token is required.")
        target_ext = extension_id or self._extension_id
        if target_ext != self._extension_id:
            raise AuthenticationError("extension_mismatch", "Extension identity mismatch.")

        digest = hash_bearer_token(token)
        now = self._now()
        with self._session_factory() as db:
            record = PairingSessionRepository.get_active_by_digest(
                db,
                token_digest=digest,
                extension_id=self._extension_id,
                now_utc=now,
            )
            if record is None:
                raise AuthenticationError("invalid_or_expired_token", "Session token is invalid, expired, or revoked.")
            return {
                "session_id": record.session_id,
                "extension_id": record.extension_id,
                "expires_at": record.expires_at,
            }

    def revoke_session(self, session_id: str) -> bool:
        now = self._now()
        with self._session_factory() as db:
            try:
                revoked = PairingSessionRepository.revoke_session(db, session_id, now)
                db.commit()
                return revoked
            except Exception:
                db.rollback()
                raise

