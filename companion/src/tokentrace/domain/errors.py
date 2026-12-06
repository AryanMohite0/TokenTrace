"""Domain errors and stable API error codes for TokenTrace Companion."""

from __future__ import annotations


class CompanionError(Exception):
    """Base error carrying a safe, non-leaking code and HTTP status."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class PairingError(CompanionError):
    """Raised when pairing fails due to expiry, lock, replay, or invalid code."""


class AuthenticationError(CompanionError):
    """Raised when bearer authentication fails or session is expired/revoked."""

    def __init__(self, code: str = "unauthorized", message: str = "Authentication required.") -> None:
        super().__init__(code=code, message=message, status_code=401)


class PersistenceBusyError(CompanionError):
    """Raised when SQLite cannot acquire a lock within busy_timeout."""

    def __init__(self, message: str = "Database temporarily busy; retry shortly.") -> None:
        super().__init__(code="database_busy", message=message, status_code=503)

