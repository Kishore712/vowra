"""Mandates on Biscuit. The owner's root key signs the
authority block; anyone holding the token can append blocks of checks, which
can only narrow what it allows (S3)."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final, Literal

import biscuit_auth as _biscuit

from vowra.crypto.keys import Ed25519KeyPair
from vowra.util.clock import iso

# The package's bundled stubs lag its API (e.g. Algorithm), so it is used untyped.
b: Any = _biscuit

ANY_COUNTERPARTY: Final = "*"
#: The right to answer fulfilment tasks (path A) for a contract.
ANSWER_RIGHT: Final = "answer"


@dataclass(frozen=True)
class MandateSpec:
    owner_id: str
    agent_id: str
    #: (contract, op) pairs; op may be ANSWER_RIGHT.
    rights: Sequence[tuple[str, str]]
    #: Pairwise ids the agent may address, or ["*"].
    counterparties: Sequence[str]
    expires_at: datetime
    #: How many further delegations (appended blocks) are allowed.
    max_depth: int = 0


@dataclass(frozen=True)
class MandateClaims:
    revocation_ids: list[str]
    owner_id: str
    agent_id: str
    rights: list[tuple[str, str]]
    counterparties: list[str]
    expires_at: str
    max_depth: int
    blocks: int


@dataclass(frozen=True)
class MandateRequest:
    agent_id: str
    contract: str
    op: str
    counterparty_pid: str
    now: datetime


@dataclass(frozen=True)
class MandateCheck:
    """`invalid`: the chain itself failed (signature, expiry, revocation, depth): an S1 failure.
    `not_covered`: a valid mandate that does not include this request: an authority failure."""

    ok: bool
    claims: MandateClaims | None = None
    kind: Literal["invalid", "not_covered"] | None = None
    reason: str = ""


def _root_private(key: Ed25519KeyPair) -> Any:
    return b.PrivateKey.from_bytes(key.seed_bytes(), b.Algorithm.Ed25519)


def _root_public(public_key_hex: str) -> Any:
    return b.PublicKey.from_bytes(bytes.fromhex(public_key_hex), b.Algorithm.Ed25519)


def mint_mandate(owner_key: Ed25519KeyPair, spec: MandateSpec) -> str:
    """Mints a mandate. Runs where the owner's key is (the SDK), never on the server."""
    if not spec.rights:
        raise ValueError("a mandate needs at least one right")
    if not spec.counterparties:
        raise ValueError("a mandate needs counterparties (or *)")
    lines = ["mandate({nonce});", "mandate_owner({owner});", "mandate_agent({agent});", "expires({exp});", "max_depth({depth});"]
    params: dict[str, Any] = {
        "nonce": secrets.token_hex(8),
        "owner": spec.owner_id,
        "agent": spec.agent_id,
        "exp": spec.expires_at,
        "depth": spec.max_depth,
    }
    for i, (contract, op) in enumerate(spec.rights):
        lines.append(f"right({{c{i}}}, {{o{i}}});")
        params[f"c{i}"], params[f"o{i}"] = contract, op
    for i, cp in enumerate(spec.counterparties):
        lines.append(f"counterparty({{p{i}}});")
        params[f"p{i}"] = cp
    lines.append("check if time($t), $t <= {exp};")
    builder = b.BiscuitBuilder("\n".join(lines), params)
    return str(builder.build(_root_private(owner_key)).to_base64())


def attenuate_mandate(
    token: str,
    owner_public_key_hex: str,
    *,
    ops: Sequence[tuple[str, str]] | None = None,
    counterparties: Sequence[str] | None = None,
    expires_at: datetime | None = None,
) -> str:
    """Appends a block of checks. Facts in appended blocks are not trusted by
    the authorizer, so the block can only narrow the token, never widen it."""
    parsed = b.Biscuit.from_base64(token, _root_public(owner_public_key_hex))
    lines: list[str] = []
    params: dict[str, Any] = {}
    if ops:
        alts = []
        for i, (c, o) in enumerate(ops):
            alts.append(f"req_op({{c{i}}}, {{o{i}}})")
            params[f"c{i}"], params[f"o{i}"] = c, o
        lines.append("check if " + " or ".join(alts) + ";")
    if counterparties:
        alts = []
        for i, p in enumerate(counterparties):
            alts.append(f"req_counterparty({{p{i}}})")
            params[f"p{i}"] = p
        lines.append("check if " + " or ".join(alts) + ";")
    if expires_at is not None:
        lines.append("check if time($t), $t <= {exp};")
        params["exp"] = expires_at
    if not lines:
        raise ValueError("attenuation needs at least one restriction")
    return str(parsed.append(b.BlockBuilder("\n".join(lines), params)).to_base64())


#: Datalog limits. Facts and iterations bound the work deterministically, so a
#: hostile token cannot make evaluation expensive. The wall-clock limit is only
#: a backstop: Biscuit's 1 ms default rejects valid mandates on a busy or
#: throttled host, which would turn CPU pressure into authorization failures.
MAX_FACTS: Final = 1000
MAX_ITERATIONS: Final = 100
MAX_TIME: Final = timedelta(milliseconds=250)


def _builder(code: str, params: dict[str, Any] | None = None) -> Any:
    builder = b.AuthorizerBuilder(code, params) if params is not None else b.AuthorizerBuilder(code)
    limits = builder.limits()
    limits.max_facts, limits.max_iterations, limits.max_time = MAX_FACTS, MAX_ITERATIONS, MAX_TIME
    builder.set_limits(limits)
    return builder


def _terms(authorizer: Any, rule: str) -> list[list[Any]]:
    return [list(f.terms) for f in authorizer.query(b.Rule(rule))]


def read_mandate(token: str, owner_public_key_hex: str) -> MandateClaims:
    """Reads the claims in the authority block after checking the signature."""
    parsed = b.Biscuit.from_base64(token, _root_public(owner_public_key_hex))
    authz = _builder("allow if true;").build(parsed)

    def one(rule: str, what: str) -> Any:
        rows = _terms(authz, rule)
        if len(rows) != 1:
            raise ValueError(f"mandate must have exactly one {what}")
        return rows[0][0]

    expires = one("q($t) <- expires($t)", "expiry")
    return MandateClaims(
        revocation_ids=[str(x) for x in parsed.revocation_ids],
        owner_id=str(one("q($o) <- mandate_owner($o)", "owner")),
        agent_id=str(one("q($a) <- mandate_agent($a)", "agent")),
        rights=sorted((str(c), str(o)) for c, o in _terms(authz, "q($c, $o) <- right($c, $o)")),
        counterparties=[str(r[0]) for r in _terms(authz, "q($p) <- counterparty($p)")],
        expires_at=iso(expires) if isinstance(expires, datetime) else str(expires),
        max_depth=int(one("q($d) <- max_depth($d)", "max_depth")),
        blocks=int(parsed.block_count()),
    )


_AUTHORIZER = """
time({now});
req_agent({agent});
req_op({contract}, {op});
req_counterparty({pid});
allow if mandate_agent($a), req_agent($a), req_op($c, $o), right($c, $o), counterparty("*");
allow if mandate_agent($a), req_agent($a), req_op($c, $o), right($c, $o), req_counterparty($p), counterparty($p);
"""


def verify_mandate(token: str, owner_public_key_hex: str, req: MandateRequest, is_revoked_id: Callable[[str], bool]) -> MandateCheck:
    """Verifies a mandate for one request: signature chain to the owner's root
    key, revocation, delegation depth, expiry and the rights, all evaluated by
    Biscuit's authorizer."""
    try:
        parsed = b.Biscuit.from_base64(token, _root_public(owner_public_key_hex))
    except Exception:
        return MandateCheck(False, kind="invalid", reason="signature does not verify against the owner's root key")
    try:
        claims = read_mandate(token, owner_public_key_hex)
    except Exception as e:
        return MandateCheck(False, kind="invalid", reason=f"malformed mandate: {e}")
    if any(is_revoked_id(r) for r in claims.revocation_ids):
        return MandateCheck(False, kind="invalid", reason="mandate revoked")
    if claims.blocks - 1 > claims.max_depth:
        return MandateCheck(False, kind="invalid", reason="delegation deeper than allowed")
    if claims.expires_at < iso(req.now):
        return MandateCheck(False, kind="invalid", reason="mandate expired")
    if claims.agent_id != req.agent_id:
        return MandateCheck(False, kind="invalid", reason="mandate issued to another agent")
    az = _builder(_AUTHORIZER, {"now": req.now, "agent": req.agent_id, "contract": req.contract, "op": req.op, "pid": req.counterparty_pid})
    try:
        az.build(parsed).authorize()
    except b.AuthorizationError:
        return MandateCheck(False, kind="not_covered", reason="mandate does not cover this request")
    return MandateCheck(True, claims=claims)
