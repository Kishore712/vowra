"""Error codes. Counterparties only ever see the small fixed set in
COUNTERPARTY_CODES, so a refusal never reveals private policy or other
contacts' activity (P4)."""

from __future__ import annotations

from typing import Final, Literal

CounterpartyCode = Literal["auth", "generic", "not_permitted", "budget", "needs_consent"]
COUNTERPARTY_CODES: Final[tuple[CounterpartyCode, ...]] = ("auth", "generic", "not_permitted", "budget", "needs_consent")

ErrorCode = Literal[
    "auth",
    "generic",
    "not_permitted",
    "budget",
    "needs_consent",
    "invalid_request",
    "not_found",
    "conflict",
    "rate_limited",
    "lapsed",
    "internal",
]

STATUS: Final[dict[str, int]] = {
    "auth": 401,
    "generic": 403,
    "not_permitted": 403,
    "budget": 403,
    "needs_consent": 202,
    "invalid_request": 400,
    "not_found": 404,
    "conflict": 409,
    "rate_limited": 429,
    "lapsed": 410,
    "internal": 500,
}


class VowraError(Exception):
    """A request-level failure with a stable code. `owner_detail` is for the
    owner only and is never sent to a counterparty."""

    def __init__(self, code: ErrorCode, message: str, owner_detail: str | None = None) -> None:
        super().__init__(message)
        self.code: ErrorCode = code
        self.message = message
        self.status = STATUS[code]
        self.owner_detail = owner_detail


def invalid(message: str) -> VowraError:
    return VowraError("invalid_request", message)


def not_found(what: str) -> VowraError:
    return VowraError("not_found", f"{what} not found")
