"""The policy pipeline (spec §8.1).

Rules live at seven levels, evaluated in order:
node → account → agent → relationship → conversation → capability → item.
Each matching rule yields an effect. Deny anywhere wins; otherwise the
strongest hold wins; otherwise allow if any rule allowed; with no matching
rule the result is `hold`, so anything unforeseen waits for the owner.

Rule decisions never read message text. The context carries only metadata:
hook, item type, capability, agent, relationship, conversation, sizes."""

from __future__ import annotations

import fnmatch
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from vowra.util import now, parse_iso

LEVELS = ("node", "account", "agent", "relationship", "conversation", "capability", "item")
HOOKS = ("send", "receive", "present", "respond", "relationship")
EFFECTS = ("allow", "hold", "hold_strong", "deny")
STRENGTH = {"allow": 0, "hold": 1, "hold_strong": 2, "deny": 3}
KINDS = ("message", "task", "task_update", "receipt", "relationship")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
BUDGET_WINDOWS = ("hour", "day", "week")
BUDGET_SCOPES = ("relationship", "conversation")
BUDGET_HOOKS = ("send", "respond", "receive")


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Context:
    hook: str
    account_id: str
    kind: str = "message"
    capability: str | None = None
    agent_id: str | None = None
    relationship_id: str | None = None
    conversation_id: str | None = None
    chars: int = 0
    parts: int = 0
    size: int = 0  # text characters plus canonical JSON length of data parts, for budgets
    via: str | None = None  # relationship hook: invite | handle
    timezone: str = "UTC"


@dataclass
class Decision:
    effect: str
    reasons: list[dict[str, Any]] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.effect == "allow"

    def to_dict(self) -> dict[str, Any]:
        return {"effect": self.effect, "reasons": self.reasons}


def validate_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Normalise and check a rule supplied by an owner or operator."""
    allowed_keys = {
        "id",
        "level",
        "hooks",
        "kinds",
        "capabilities",
        "agent_id",
        "relationship_id",
        "conversation_id",
        "via",
        "effect",
        "hours",
        "until",
        "max_chars",
        "limit",
        "budget",
        "note",
        "origin",
    }
    unknown = set(rule) - allowed_keys
    if unknown:
        raise RuleError(f"unknown rule fields: {sorted(unknown)}")
    level = rule.get("level")
    if level not in LEVELS:
        raise RuleError(f"level must be one of {LEVELS}")
    if rule.get("effect") not in EFFECTS:
        raise RuleError(f"effect must be one of {EFFECTS}")
    hooks = rule.get("hooks", ["*"])
    if not isinstance(hooks, list) or not all(h in (*HOOKS, "*") for h in hooks):
        raise RuleError(f"hooks must be a list of {HOOKS} or '*'")
    kinds = rule.get("kinds", [])
    if not isinstance(kinds, list) or not all(k in KINDS for k in kinds):
        raise RuleError(f"kinds must be a list of {KINDS}")
    caps = rule.get("capabilities", [])
    if not isinstance(caps, list) or not all(isinstance(c, str) and 0 < len(c) <= 80 for c in caps):
        raise RuleError("capabilities must be a list of names or globs")
    if caps and rule["effect"] == "allow":
        raise RuleError("a rule for a type of request can only hold or block it: the sender writes that label, so it can't be a reason to allow")
    scope_field = {"agent": "agent_id", "relationship": "relationship_id", "conversation": "conversation_id"}.get(level)
    if scope_field and not rule.get(scope_field):
        raise RuleError(f"{level} rules need {scope_field}")
    if "hours" in rule:
        h = rule["hours"]
        if not isinstance(h, dict) or not {"from", "to"} <= set(h):
            raise RuleError("hours needs from and to (HH:MM)")
        for k in ("from", "to"):
            _parse_hhmm(h[k])
        if not all(d in DAYS for d in h.get("days", DAYS)):
            raise RuleError(f"hours.days must be from {DAYS}")
    if "until" in rule:
        parse_iso(rule["until"])
    if "max_chars" in rule and (not isinstance(rule["max_chars"], int) or rule["max_chars"] < 0):
        raise RuleError("max_chars must be a non-negative integer")
    if "limit" in rule:
        lim = rule["limit"]
        if not isinstance(lim, dict) or not isinstance(lim.get("max"), int) or lim["max"] < 1 or lim.get("per") not in ("hour", "day"):
            raise RuleError("limit needs max (a positive integer) and per (hour|day)")
    if "budget" in rule:
        b = rule["budget"]
        if (
            not isinstance(b, dict)
            or set(b) - {"max", "per", "scope"}
            or not isinstance(b.get("max"), int)
            or isinstance(b.get("max"), bool)
            or b["max"] < 1
            or b.get("per") not in BUDGET_WINDOWS
            or b.get("scope", "relationship") not in BUDGET_SCOPES
        ):
            raise RuleError("budget needs max (a positive integer of characters), per (hour|day|week) and optional scope (relationship|conversation)")
        if "*" in hooks or not set(hooks) <= set(BUDGET_HOOKS):
            raise RuleError(f"budget rules need hooks from {BUDGET_HOOKS}")
    return {**rule, "hooks": hooks}


def _parse_hhmm(s: str) -> int:
    try:
        hh, mm = s.split(":")
        v = int(hh) * 60 + int(mm)
    except (ValueError, AttributeError) as exc:
        raise RuleError("time must be HH:MM") from exc
    if not 0 <= v <= 24 * 60:
        raise RuleError("time must be HH:MM")
    return v


def _local(tz: str, at: datetime) -> datetime:
    try:
        return at.astimezone(ZoneInfo(tz))
    except ZoneInfoNotFoundError:
        return at


CountFn = Callable[[dict[str, Any], Context, str], int]
# usage(rule, ctx, per, scope) -> size already sent (send/respond) or delivered (receive) in the window
UsageFn = Callable[[dict[str, Any], Context, str, str], int]


def _matches(rule: dict[str, Any], ctx: Context, count: CountFn | None, at: datetime, usage: UsageFn | None = None) -> bool:
    if "*" not in rule["hooks"] and ctx.hook not in rule["hooks"]:
        return False
    if rule.get("kinds") and ctx.kind not in rule["kinds"]:
        return False
    caps = rule.get("capabilities")
    if caps and rule["effect"] == "allow":
        return False  # the label is the sender's own claim: it may make a decision stricter, never looser
    if caps and not any(fnmatch.fnmatchcase(ctx.capability or "", c) for c in caps):
        return False
    for f in ("agent_id", "relationship_id", "conversation_id", "via"):
        if rule.get(f) is not None and rule[f] != getattr(ctx, f):
            return False
    if "until" in rule and at > parse_iso(rule["until"]):
        return False
    if "hours" in rule:
        h = rule["hours"]
        local = _local(h.get("tz") or ctx.timezone, at)
        minute = local.hour * 60 + local.minute
        inside = DAYS[local.weekday()] in h.get("days", DAYS) and _parse_hhmm(h["from"]) <= minute < _parse_hhmm(h["to"])
        # An hours rule applies *outside* its window when it says so.
        if inside == bool(h.get("outside", False)):
            return False
    if "max_chars" in rule and ctx.chars <= rule["max_chars"]:
        return False  # the rule fires only when the item is longer than max_chars
    if "limit" in rule:
        lim = rule["limit"]
        if count is None or count(rule, ctx, lim["per"]) < lim["max"]:
            return False  # the rule fires once the count reaches max
    if "budget" in rule:
        b = rule["budget"]
        if usage is None or usage(rule, ctx, b["per"], b.get("scope", "relationship")) + ctx.size <= b["max"]:
            return False  # the rule fires once this item would take the running total past max
    return True


def evaluate(
    rules_by_level: Mapping[str, Iterable[dict[str, Any]]],
    ctx: Context,
    count: CountFn | None = None,
    at: datetime | None = None,
    usage: UsageFn | None = None,
) -> Decision:
    at = at or now()
    strongest: str | None = None
    reasons: list[dict[str, Any]] = []
    for level in LEVELS:
        for rule in rules_by_level.get(level, ()):
            if _matches(rule, ctx, count, at, usage):
                effect = rule["effect"]
                reasons.append({"level": level, "rule": rule.get("id", "?"), "effect": effect, "note": rule.get("note", "")})
                if strongest is None or STRENGTH[effect] > STRENGTH[strongest]:
                    strongest = effect
    if strongest is None:
        return Decision("hold", [{"level": "default", "rule": "default", "effect": "hold", "note": "no rule allows this yet"}])
    return Decision(strongest, reasons)


# ---------------------------------------------------------------------------
# Presets: relationship-level rule sets an owner picks in one tap.


def _r(rid: str, hooks: list[str], effect: str, **extra: Any) -> dict[str, Any]:
    return {"id": f"preset:{rid}", "level": "relationship", "hooks": hooks, "effect": effect, "origin": "preset", **extra}


_COMMON = [
    _r("updates", ["receive"], "allow", kinds=["task_update", "receipt", "relationship"], note="answers to my own requests"),
]

PRESETS: dict[str, dict[str, Any]] = {
    "restricted": {
        "title": "Restricted",
        "summary": "Everything they send waits for your approval, and so does everything your agents send them.",
        "rules": [
            *_COMMON,
            _r("in", ["receive"], "hold", kinds=["message", "task"]),
            _r("out", ["send"], "allow"),
            _r("reply", ["respond"], "hold"),
            _r("volume", ["receive"], "deny", kinds=["message", "task"], limit={"max": 20, "per": "day"}, note="at most 20 a day"),
        ],
    },
    "friend": {
        "title": "Friend",
        "summary": "Their messages reach your agents. Fixed-format answers go out directly; free text waits unless the agent has no private information.",
        "rules": [
            *_COMMON,
            _r("in", ["receive"], "allow", kinds=["message", "task"]),
            _r("out", ["send", "respond"], "allow"),
            _r("volume", ["receive"], "deny", kinds=["message", "task"], limit={"max": 200, "per": "day"}, note="at most 200 a day"),
        ],
    },
    "family": {
        "title": "Family",
        "summary": "Like Friend, with a higher daily limit.",
        "rules": [
            *_COMMON,
            _r("in", ["receive"], "allow", kinds=["message", "task"]),
            _r("out", ["send", "respond"], "allow"),
            _r("volume", ["receive"], "deny", kinds=["message", "task"], limit={"max": 500, "per": "day"}, note="at most 500 a day"),
        ],
    },
    "colleague": {
        "title": "Colleague",
        "summary": "Their messages reach your agents during working hours (Mon–Fri 08:00–19:00); outside them they wait for you.",
        "rules": [
            *_COMMON,
            _r("in", ["receive"], "allow", kinds=["message", "task"]),
            _r(
                "after-hours",
                ["receive"],
                "hold",
                kinds=["message", "task"],
                hours={"from": "08:00", "to": "19:00", "days": ["mon", "tue", "wed", "thu", "fri"], "outside": True},
                note="outside working hours",
            ),
            _r("out", ["send", "respond"], "allow"),
            _r("volume", ["receive"], "deny", kinds=["message", "task"], limit={"max": 200, "per": "day"}, note="at most 200 a day"),
        ],
    },
    "service": {
        "title": "Service",
        "summary": "Their requests reach your agents; their messages and everything your agents send them wait for your approval.",
        "rules": [
            *_COMMON,
            _r("tasks", ["receive"], "allow", kinds=["task"]),
            _r("messages", ["receive"], "hold", kinds=["message"]),
            _r("out", ["send"], "allow"),
            _r("reply", ["respond"], "hold"),
            _r("volume", ["receive"], "deny", kinds=["message", "task"], limit={"max": 100, "per": "day"}, note="at most 100 a day"),
        ],
    },
}

# Account-level defaults every account starts with. Owners can add rules on
# top (deny always wins), but these keep the basics working.
ACCOUNT_DEFAULTS: list[dict[str, Any]] = [
    {
        "id": "default:present",
        "level": "account",
        "hooks": ["present"],
        "effect": "allow",
        "origin": "default",
        "note": "my agents can see items from my contacts",
    },
    {
        "id": "default:invite",
        "level": "account",
        "hooks": ["relationship"],
        "via": "invite",
        "effect": "allow",
        "origin": "default",
        "note": "people holding an invite link I created can connect",
    },
    {
        "id": "default:handle",
        "level": "account",
        "hooks": ["relationship"],
        "via": "handle",
        "effect": "hold",
        "origin": "default",
        "note": "requests by handle wait for me",
    },
]

# Item-level limits enforced before policy (spec §7).
MAX_TEXT = 8000
MAX_PARTS = 20
MAX_DATA = 64 * 1024


def preset_rules(preset: str, relationship_id: str) -> list[dict[str, Any]]:
    if preset not in PRESETS:
        raise RuleError(f"unknown preset {preset!r}; choose from {sorted(PRESETS)}")
    return [{**r, "relationship_id": relationship_id} for r in PRESETS[preset]["rules"]]


def describe(rule: dict[str, Any]) -> str:
    """One plain sentence for the console."""
    what = "/".join(rule.get("kinds") or ["anything"])
    hooks = {"send": "sending", "receive": "receiving", "present": "showing to agents", "respond": "replying", "relationship": "connection requests"}
    when = ", ".join(hooks.get(h, h) for h in rule["hooks"]) if "*" not in rule["hooks"] else "everything"
    effect = {"allow": "is allowed", "hold": "waits for your approval", "hold_strong": "needs your approval with a passkey", "deny": "is blocked"}[
        rule["effect"]
    ]
    extra = []
    if rule.get("capabilities"):
        extra.append("for " + ", ".join(rule["capabilities"]))
    if "limit" in rule:
        extra.append(f"after {rule['limit']['max']} per {rule['limit']['per']}")
    if "hours" in rule:
        h = rule["hours"]
        extra.append(("outside " if h.get("outside") else "during ") + f"{h['from']}-{h['to']}")
    if "until" in rule:
        extra.append(f"until {rule['until']}")
    if "max_chars" in rule:
        extra.append(f"when longer than {rule['max_chars']} characters")
    if "budget" in rule:
        b = rule["budget"]
        scope = "this conversation" if b.get("scope") == "conversation" else "this contact"
        extra.append(f"once more than {b['max']} characters in a {b['per']} with {scope}")
    return f"{when.capitalize()} {what} {effect}" + (" (" + "; ".join(extra) + ")" if extra else "") + "."
