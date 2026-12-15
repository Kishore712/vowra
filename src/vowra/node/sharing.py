"""What an agent may share with a contact: declarations, the scan, fixed reply
formats and the default decision for each outgoing message.

Everything here is a fixed check; no model is involved. A declaration and a scan
result can only make a decision stricter. They never allow anything by
themselves, because an agent that was fooled can also declare the wrong thing."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from vowra.util import now

SOURCES = ("owner", "calendar", "email", "file", "web", "memory", "contact", "own_knowledge", "other")
SENSITIVITIES = ("public", "personal", "confidential", "secret")
TRUSTED_PRESETS = ("friend", "family", "colleague")
MAX_ATTEMPTS = 3
COPY_WORDS = 7  # this many consecutive words copied from another contact count as their information


class SharingError(ValueError):
    """The declaration or format is wrong; the agent can fix it and try again."""


# ---------------------------------------------------------------- declaration
DECLARATION_HELP: dict[str, Any] = {
    "shares": [{"type": "availability", "source": "calendar", "sensitivity": "personal"}],
    "unsure": False,
    "sources": list(SOURCES),
    "sensitivities": list(SENSITIVITIES),
    "note": "list everything you share; use an empty list if you share nothing about your owner; "
    "source 'contact' also needs contact_id; set unsure to true to let your owner decide",
}


def validate_declaration(d: Any) -> dict[str, Any]:
    if not isinstance(d, dict):
        raise SharingError("a declaration is required: say what you share, where it came from and how sensitive it is")
    unknown = set(d) - {"shares", "unsure", "prompted_by"}
    if unknown:
        raise SharingError(f"unknown declaration fields: {sorted(map(str, unknown))}")
    shares = d.get("shares")
    if not isinstance(shares, list) or len(shares) > 20:
        raise SharingError("declaration.shares must be a list (empty if you share nothing about your owner)")
    unsure = d.get("unsure", False)
    if not isinstance(unsure, bool):
        raise SharingError("declaration.unsure must be true or false")
    out = []
    for s in shares:
        if not isinstance(s, dict) or set(s) - {"type", "source", "sensitivity", "contact_id"}:
            raise SharingError("each share needs type, source and sensitivity")
        t = s.get("type")
        if not isinstance(t, str) or not 1 <= len(t.strip()) <= 60:
            raise SharingError("each share needs a short type, for example availability or address")
        if s.get("source") not in SOURCES:
            raise SharingError(f"each share needs a source from {list(SOURCES)}")
        if s.get("sensitivity") not in SENSITIVITIES:
            raise SharingError(f"each share needs a sensitivity from {list(SENSITIVITIES)}")
        entry = {"type": t.strip(), "source": s["source"], "sensitivity": s["sensitivity"]}
        if s["source"] == "contact":
            if not isinstance(s.get("contact_id"), str) or not s["contact_id"]:
                raise SharingError("a share that came from a contact needs their contact_id")
            entry["contact_id"] = s["contact_id"]
        out.append(entry)
    prompted = d.get("prompted_by")
    if prompted is not None and (not isinstance(prompted, str) or not 1 <= len(prompted) <= 80):
        raise SharingError("declaration.prompted_by must be 'owner' or an item id")
    return {"shares": out, "unsure": unsure, "prompted_by": prompted}


# ----------------------------------------------------------------------- scan
_INVISIBLE = re.compile("[­​-‏⁠-⁤﻿]")
_SEP = r"[ \t\r\n\-._/,‐-―]{0,3}"
_DIGIT_RUN = re.compile(rf"\d(?:{_SEP}\d){{12,40}}")
_SECRET_KEYS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}"
    r"|\bglpat-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9_-]{20,}|\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|\bxox[abeoprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{35}|\bya29\.[0-9A-Za-z_-]{20,}|\bvw[ar]_[A-Za-z0-9_-]{20,}|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
)
_US_SSN = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}([- ])(?!00)\d{2}\1(?!0000)\d{4}(?![\d-])")
_UK_NINO = re.compile(r"\b(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b")
_IN_PAN = re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b")
_IN_AADHAAR = re.compile(r"(?<![\d+])[2-9]\d{3}[ -]\d{4}[ -]\d{4}(?![ -]?\d)")
_LABELLED_ID = re.compile(r"\b(?:ssn|social security(?: number| no\.?)?|aadhaar|aadhar)\b\D{0,15}((?:\d[ -]?){8,11}\d)\b", re.I)
_LABELLED_SECRET = re.compile(r"\b(?:password|passcode|passphrase|pwd|pin|otp|cvv|cvc)\b\s*(?:is|:|=)\s*\S{3,}", re.I)
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?")
_PHONE = re.compile(r"(?<![\w.])(\+?)\(?\d(?:[ ().\-]{0,2}\d){7,14}(?!\w)")
_ADDRESS = re.compile(
    r"\b\d{1,5}[A-Za-z]?,?\s+(?:[A-Za-z][\w'.]*\s+){1,4}(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|court|ct|boulevard|blvd|way|place|"
    r"square|terrace|close|crescent|highway|nagar|marg|colony)\b",
    re.I,
)
_UK_POSTCODE = re.compile(r"\b[A-Z]{1,2}\d[A-Z\d]? ?\d[ABD-HJLNP-UW-Z]{2}\b")


def _normal(text: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))


def _squash(text: str) -> str:
    return "".join(c for c in _normal(text).casefold() if c.isalnum())


def strings_of(value: Any) -> Iterable[str]:
    """Every piece of text or number in a JSON value, keys included."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from strings_of(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings_of(v)
    elif value is not None and not isinstance(value, bool):
        yield str(value)


def text_of(parts: Iterable[dict[str, Any]]) -> str:
    """All content of the parts as one text, so a value split across parts is still seen."""
    out: list[str] = []
    for p in parts:
        out.extend([p.get("text", "")] if p.get("type") == "text" else strings_of(p.get("data")))
    return "\n".join(out)


def luhn(digits: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def _is_card(digits: str) -> bool:
    n = len(digits)
    brand = (
        (digits[0] == "4" and n in (13, 16, 19))
        or (n == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720))
        or (n == 15 and digits[:2] in ("34", "37"))
        or (n == 14 and digits[:2] in ("30", "36", "38"))
        or (16 <= n <= 19 and digits[:2] in ("35", "50", "60", "62", "64", "65", "81", "82"))
    )
    return brand and luhn(digits)


def _has_card(text: str) -> bool:
    for m in _DIGIT_RUN.finditer(text):
        groups = re.findall(r"\d+", m.group())
        for i in range(len(groups)):  # try every run of whole groups, so a leading or trailing number doesn't hide the card
            digits = ""
            for g in groups[i:]:
                digits += g
                if len(digits) > 19:
                    break
                if len(digits) >= 13 and _is_card(digits):
                    return True
    return False


_VD = ("0123456789", "1234067895", "2340178956", "3401289567", "4012395678", "5987604321", "6598710432", "7659821043", "8765932104", "9876543210")
_VP = ("0123456789", "1576283094", "5803796142", "8916043527", "9453126870", "4286573901", "2793806415", "7046913258")


def verhoeff(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = int(_VD[c][int(_VP[i % 8][int(ch)])])
    return c == 0


def scan(text: str, protected: Iterable[dict[str, Any]] = ()) -> tuple[list[str], list[str]]:
    """Returns (secrets, private): what must never leave, and what needs the owner."""
    t = _normal(text)
    secrets: list[str] = []
    private: list[str] = []
    if _has_card(t):
        secrets.append("a card number")
    if _SECRET_KEYS.search(t):
        secrets.append("a secret key or token")
    if (
        _US_SSN.search(t)
        or _UK_NINO.search(t)
        or _IN_PAN.search(t)
        or _LABELLED_ID.search(t)
        or any(verhoeff(re.sub(r"\D", "", m.group())) for m in _IN_AADHAAR.finditer(t))
    ):
        secrets.append("a government ID number")
    squashed = _squash(text)
    for p in protected:
        if _squash(p["value"]) in squashed:
            private.append(f"your protected value '{p['label']}'")
    if _LABELLED_SECRET.search(t):
        private.append("something that looks like a password or PIN")
    for m in _PHONE.finditer(_DATE.sub(" ", t)):
        digits = re.sub(r"\D", "", m.group())
        if m.group(1) or len(digits) in (10, 11):
            private.append("a phone number")
            break
    if _ADDRESS.search(t) or _UK_POSTCODE.search(t):
        private.append("an address")
    return secrets, private


def protected_value(value: Any) -> str:
    if not isinstance(value, str) or len(_squash(value)) < 4 or len(value) > 200:
        raise SharingError("a protected value needs at least 4 letters or digits and at most 200 characters")
    return value


def copied_from(text: str, others: Iterable[tuple[str, str]]) -> str | None:
    """The contact whose words appear in text, if COPY_WORDS of them in a row do."""
    words = re.findall(r"\w+", _normal(text).casefold())
    mine = {tuple(words[i : i + COPY_WORDS]) for i in range(len(words) - COPY_WORDS + 1)}
    if not mine:
        return None
    for who, content in others:
        w = re.findall(r"\w+", _normal(content).casefold())
        if any(tuple(w[i : i + COPY_WORDS]) in mine for i in range(len(w) - COPY_WORDS + 1)):
            return who
    return None


# -------------------------------------------------------------- fixed formats
_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")
STEP_MINUTES = 15
HORIZON_DAYS = 366


def _time(v: Any, name: str) -> datetime:
    if not isinstance(v, str) or not _TIME.match(v):
        raise SharingError(f"{name} must look like 2026-12-18T18:00")
    try:
        t = datetime.fromisoformat(v)
    except ValueError as exc:
        raise SharingError(f"{name} is not a real date and time") from exc
    today = now().replace(tzinfo=None)
    if t.minute % STEP_MINUTES or not today - timedelta(days=2) <= t <= today + timedelta(days=HORIZON_DAYS):
        raise SharingError(f"{name} must be on a quarter hour within the next year")
    return t


def _keys(f: dict[str, Any], required: set[str], optional: set[str] | None = None) -> None:
    extra, missing = set(f) - required - (optional or set()), required - set(f)
    if extra or missing:
        raise SharingError(
            "; ".join(x for x in (f"missing fields {sorted(missing)}" if missing else "", f"unknown fields {sorted(extra)}" if extra else "") if x)
        )


def _minutes(v: Any) -> None:
    if isinstance(v, bool) or not isinstance(v, int) or not STEP_MINUTES <= v <= 720 or v % STEP_MINUTES:
        raise SharingError("duration_minutes must be a multiple of 15, from 15 to 720")


def _range(f: Any, name: str) -> None:
    if not isinstance(f, dict):
        raise SharingError(f"{name} must be an object with start and end")
    _keys(f, {"start", "end"})
    if _time(f["end"], f"{name}.end") <= _time(f["start"], f"{name}.start"):
        raise SharingError(f"{name} must end after it starts")


def _availability_request(f: dict[str, Any]) -> None:
    _keys(f, {"start", "end"}, {"duration_minutes"})
    _range({"start": f["start"], "end": f["end"]}, "the period")
    if "duration_minutes" in f:
        _minutes(f["duration_minutes"])


def _availability_reply(f: dict[str, Any]) -> None:
    _keys(f, {"free"})
    if not isinstance(f["free"], list) or len(f["free"]) > 14:
        raise SharingError("free must be a list of at most 14 periods (empty if there is no free time)")
    for i, r in enumerate(f["free"]):
        _range(r, f"free[{i}]")


def _meeting(f: dict[str, Any]) -> None:
    _keys(f, {"start", "duration_minutes"}, {"place"})
    _time(f["start"], "start")
    _minutes(f["duration_minutes"])
    if "place" in f and (not isinstance(f["place"], str) or not 1 <= len(f["place"]) <= 60):
        raise SharingError("place must be 1-60 characters")


def _meeting_reply(f: dict[str, Any]) -> None:
    answer = f.get("answer")
    if answer == "decline":
        _keys(f, {"answer"})
    elif answer in ("accept", "counter"):
        _meeting({k: v for k, v in f.items() if k != "answer"})
    else:
        raise SharingError("answer must be accept, counter or decline")


FORMATS: dict[str, dict[str, Any]] = {
    "availability": {
        "request": (_availability_request, {"start": "start of the period", "end": "end of the period", "duration_minutes": "optional length needed"}),
        "reply": (_availability_reply, {"free": "list of {start, end} periods, at most 14"}),
    },
    "meeting_proposal": {
        "request": (_meeting, {"start": "start time", "duration_minutes": "15-720", "place": "optional, at most 60 characters"}),
        "reply": (
            _meeting_reply,
            {"answer": "accept, counter or decline", "start": "for accept or counter", "duration_minutes": "for accept or counter", "place": "optional"},
        ),
    },
}


def example(name: str, role: str) -> dict[str, Any]:
    day = (now() + timedelta(days=3)).strftime("%Y-%m-%d")
    start, end = f"{day}T18:00", f"{day}T21:00"
    if name == "availability":
        return {"start": start, "end": end, "duration_minutes": 60} if role == "request" else {"free": [{"start": start, "end": end}]}
    meeting: dict[str, Any] = {"start": start, "duration_minutes": 60}
    return meeting if role == "request" else {"answer": "accept", **meeting}


def describe_format(name: str, role: str) -> dict[str, Any]:
    return {"format": name, "fields": FORMATS[name][role][1], "example": example(name, role)}


def build(name: str, role: str, fields: Any) -> list[dict[str, Any]]:
    if name not in FORMATS:
        raise SharingError(f"unknown format; choose from {sorted(FORMATS)}")
    if not isinstance(fields, dict):
        raise SharingError("fields must be an object")
    FORMATS[name][role][0](fields)
    return [{"type": "data", "data": {"format": name, **fields}}]


def fits(name: str, role: str, parts: list[dict[str, Any]]) -> bool:
    if len(parts) != 1 or parts[0].get("type") != "data" or parts[0]["data"].get("format") != name:
        return False
    try:
        build(name, role, {k: v for k, v in parts[0]["data"].items() if k != "format"})
    except SharingError:
        return False
    return True


def has_free_text(parts: list[dict[str, Any]], asked: list[dict[str, Any]] | None = None) -> bool:
    """A fixed format still has room for free text if it names a place the contact didn't propose themselves."""
    place = parts[0]["data"].get("place") if parts and parts[0].get("type") == "data" else None
    return place is not None and not any(p.get("type") == "data" and p["data"].get("place") == place for p in asked or [])


# ----------------------------------------------------------- default decision
def default_decision(
    declaration: dict[str, Any], *, secrets: list[str], conflict: str | None, private: list[str], trusted: bool, new: bool, fixed: bool, private_access: bool
) -> tuple[str, str, str]:
    """The default order for an outgoing message: the first match decides. Returns (effect, rule, why)."""
    shares = declaration["shares"]
    if secrets:
        return "deny", "sharing:secret", "it contains " + " and ".join(secrets)
    if any(s["sensitivity"] == "secret" for s in shares):
        return "deny", "sharing:secret", "the agent declared a secret"
    if declaration["unsure"]:
        return "hold", "sharing:unsure", "the agent is unsure"
    if any(s["sensitivity"] == "confidential" for s in shares):
        return "hold", "sharing:confidential", "the agent declared confidential information"
    if conflict:
        return "hold", "sharing:conflict", conflict
    if private:
        return "hold", "sharing:private", "it contains " + " and ".join(private)
    if not trusted:
        return "hold", "sharing:contact", "everything to this contact needs your approval"
    if new:
        return "hold", "sharing:new-contact", "this is the first message to this contact"
    if fixed:
        return "allow", "sharing:fixed-format", "it uses a fixed format"
    if private_access:
        return "hold", "sharing:free-text", "it is free text from an agent with access to private information"
    return "allow", "sharing:free-text", "it is free text from an agent without access to private information"
