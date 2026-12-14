"""Generates the animated SVG diagrams used in the README.

GitHub renders README images without JavaScript, but SVG SMIL animation
(<animate>, <animateMotion>) plays. Every diagram here is a self-contained SVG
with its own dark background, so it reads well in light and dark themes.

    python docs/assets/build_diagrams.py
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent

FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
BG_TOP, BG_BOTTOM = "#0b1020", "#131c38"
NODE, NODE_STROKE, TEXT, MUTED = "#182241", "#33426e", "#e8edff", "#9aa6cf"
BLUE, GREEN, AMBER, PINK, RED, VIOLET = "#60a5fa", "#34d399", "#fbbf24", "#f472b6", "#f87171", "#a78bfa"


def _f(x: float) -> str:
    return f"{x:.4f}".rstrip("0").rstrip(".") or "0"


@dataclass
class Svg:
    width: int
    height: int
    title: str
    desc: str
    cycle: float  # seconds for one loop of the animation

    def __post_init__(self) -> None:
        self.parts: list[str] = []
        self.defs: list[str] = []

    def add(self, s: str) -> None:
        self.parts.append(s)

    def render(self) -> str:
        head = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" '
            f'viewBox="0 0 {self.width} {self.height}" role="img" aria-labelledby="t d">'
            f'<title id="t">{escape(self.title)}</title><desc id="d">{escape(self.desc)}</desc>'
            "<defs>"
            f'<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{BG_TOP}"/>'
            f'<stop offset="1" stop-color="{BG_BOTTOM}"/></linearGradient>'
            '<filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3" result="b"/>'
            '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'
            f'<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M0 0L10 5L0 10z" fill="{NODE_STROKE}"/></marker>' + "".join(self.defs) + "</defs>"
            f'<rect width="{self.width}" height="{self.height}" rx="18" fill="url(#bg)"/>'
        )
        return head + "".join(self.parts) + "</svg>\n"

    # ------------------------------------------------------------- primitives
    def text(self, x: float, y: float, s: str, size: float = 13, fill: str = TEXT, weight: int = 500,
             anchor: str = "middle", mono: bool = False, extra: str = "") -> None:  # fmt: skip
        family = MONO if mono else FONT
        self.add(
            f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
            f'fill="{fill}" text-anchor="{anchor}"{extra}>{escape(s)}</text>'
        )

    def node(self, x: float, y: float, w: float, h: float, title: str, sub: str = "", accent: str = BLUE,
             glow: tuple[float, float] | None = None, glow_color: str | None = None) -> None:  # fmt: skip
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{NODE}" stroke="{NODE_STROKE}" stroke-width="1.5"/>')
        self.add(f'<rect x="{x}" y="{y + 12}" width="3" height="{h - 24}" rx="1.5" fill="{accent}"/>')
        if glow is not None:
            self.add(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="none" stroke="{glow_color or accent}" '
                f'stroke-width="2.5" filter="url(#glow)" opacity="0">{self.window("opacity", glow, (0, 1))}</rect>'
            )
        cy = y + h / 2 + (-4 if sub else 5)
        self.text(x + w / 2, cy, title, size=14, weight=650)
        if sub:
            self.text(x + w / 2, cy + 18, sub, size=11, fill=MUTED, weight=450)

    def edge(self, d: str, dashed: bool = False, arrow: bool = True) -> None:
        dash = ' stroke-dasharray="5 6"' if dashed else ""
        marker = ' marker-end="url(#arrow)"' if arrow else ""
        self.add(f'<path d="{d}" fill="none" stroke="{NODE_STROKE}" stroke-width="2"{dash}{marker}/>')

    def window(self, attr: str, span: tuple[float, float], vals: tuple[float, float], fade: float = 0.015) -> str:
        """An animation of `attr` that is vals[1] during span (fractions of the cycle) and vals[0] otherwise."""
        a, b = span
        a0, b1 = max(a - fade, 0.0), min(b + fade, 1.0)
        times = [0.0, a0, a, b, b1, 1.0]
        values = [vals[0], vals[0], vals[1], vals[1], vals[0], vals[0]]
        # keyTimes must be strictly increasing (or equal) and start at 0 / end at 1.
        kt = ";".join(_f(t) for t in times)
        kv = ";".join(_f(v) for v in values)
        return f'<animate attributeName="{attr}" dur="{self.cycle}s" repeatCount="indefinite" keyTimes="{kt}" values="{kv}" calcMode="linear"/>'

    def packet(self, path: str, span: tuple[float, float], color: str, label: str = "", r: float = 6.5) -> None:
        """A dot that travels along `path` during span and is hidden otherwise."""
        a, b = span
        motion = (
            f'<animateMotion dur="{self.cycle}s" repeatCount="indefinite" path="{path}" calcMode="linear" '
            f'keyPoints="0;0;1;1" keyTimes="0;{_f(a)};{_f(b)};1"/>'
        )
        lab = ""
        if label:
            lab = (
                f'<rect x="10" y="-23" width="{len(label) * 6.6 + 14}" height="20" rx="10" fill="{BG_TOP}" stroke="{color}" stroke-width="1"/>'
                f'<text x="{17}" y="-9" font-family="{MONO}" font-size="11" fill="{color}">{escape(label)}</text>'
            )
        self.add(
            f'<g opacity="0">{self.window("opacity", span, (0, 1), fade=0.01)}{motion}'
            f'<circle r="{r}" fill="{color}" filter="url(#glow)"/>{lab}</g>'
        )

    def caption(self, x: float, y: float, steps: list[tuple[tuple[float, float], str]], color: str = TEXT) -> None:
        for span, s in steps:
            self.add(
                f'<g opacity="0">{self.window("opacity", span, (0, 1), fade=0.02)}'
                f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="14" font-weight="500" fill="{color}" text-anchor="middle">{escape(s)}</text></g>'
            )


# --------------------------------------------------------------------------
def architecture() -> Svg:
    s = Svg(980, 470, "Vowra architecture and request flow",
            "Alice's assistant sends a typed request to Vowra. The Gateway validates it, the Policy Decision Point "
            "checks authority and budget, the Fulfilment Router answers from Bob's calendar, the answer is rechecked "
            "and committed at t*, receipts go to the transparency log, and the result returns to Alice.", cycle=11)  # fmt: skip
    s.text(490, 38, "How a request flows through Vowra", size=19, weight=700)
    s.text(
        490,
        60,
        "agents never talk to each other directly: every request is typed, decided, bounded and logged",
        size=12.5,
        fill=MUTED,
        weight=450,
    )

    # Vowra boundary
    s.add(
        f'<rect x="250" y="84" width="480" height="300" rx="16" fill="#0f1730" stroke="{VIOLET}" stroke-opacity=".55" stroke-dasharray="6 6"/>'
    )
    s.text(268, 106, "VOWRA SERVICE", size=11, fill=VIOLET, weight=700, anchor="start", extra=' letter-spacing="1.5"')

    T = {  # timeline, as fractions of the cycle
        "in": (0.02, 0.11), "gw": (0.11, 0.19), "pdp": (0.19, 0.29), "fr": (0.29, 0.37), "cal": (0.37, 0.47),
        "back": (0.48, 0.57), "commit": (0.57, 0.65), "log": (0.66, 0.75), "out": (0.66, 0.84),
    }  # fmt: skip
    # Clients
    s.node(40, 170, 170, 64, "Alice's assistant", "MCP · SDK", accent=BLUE, glow=(T["in"][0], T["in"][1]))
    s.node(40, 310, 170, 56, "Alice", "owner key · receipts", accent=AMBER, glow=(T["log"][0], 0.9), glow_color=AMBER)
    # Inside Vowra
    s.node(275, 125, 130, 62, "Gateway", "validate params", accent=BLUE, glow=(T["gw"][0], T["gw"][1]))
    s.node(425, 125, 130, 62, "Decision", "Cedar · Biscuit", accent=VIOLET, glow=(T["pdp"][0], T["pdp"][1]), glow_color=VIOLET)
    s.node(575, 125, 130, 62, "Fulfilment", "paths S · A · H", accent=GREEN, glow=(T["fr"][0], T["back"][1]), glow_color=GREEN)
    s.node(500, 225, 205, 62, "t* commit", "decide again · charge · release", accent=GREEN, glow=(T["commit"][0], T["commit"][1]), glow_color=GREEN)  # fmt: skip
    s.node(275, 225, 205, 62, "Exposure", "per-contact weekly allotment", accent=PINK, glow=(T["pdp"][0] + 0.03, T["commit"][1]), glow_color=PINK)  # fmt: skip
    s.node(275, 312, 430, 52, "Transparency log", "RFC 9162 Merkle tree · salted commitments · signed checkpoints", accent=AMBER,
           glow=(T["log"][0], T["log"][1]), glow_color=AMBER)  # fmt: skip
    # Bob's side
    s.node(770, 110, 170, 62, "Bob's calendar", "path S: source", accent=GREEN, glow=(T["cal"][0], T["cal"][1]), glow_color=GREEN)
    s.node(770, 200, 170, 62, "Bob's assistant", "path A: in range", accent=PINK)
    s.node(770, 290, 170, 62, "Bob", "path H · consent", accent=AMBER)

    # Edges
    s.edge("M210 202 H275")
    s.edge("M405 156 H425")
    s.edge("M555 156 H575")
    s.edge("M705 141 H770")
    s.edge("M705 172 C740 172 740 231 770 231", dashed=True)
    s.edge("M705 180 C750 190 745 321 770 321", dashed=True)
    s.edge("M640 187 V225")
    s.edge("M455 187 V225", dashed=True)
    s.edge("M600 287 V312")
    s.edge("M275 338 H210", dashed=True)

    # Packets
    s.packet("M210 202 H275", T["in"], BLUE, "ask_availability")
    s.packet("M340 156 H425", T["gw"], BLUE)
    s.packet("M490 156 H575", T["pdp"], VIOLET, "allow")
    s.packet("M455 187 V225", (T["pdp"][0] + 0.03, T["pdp"][1]), PINK, "reserve")
    s.packet("M640 156 H705 L770 141", T["fr"], GREEN)
    s.packet("M770 141 L705 141", T["cal"], GREEN, "3 free slots")
    s.packet("M705 156 H640 V225", T["back"], GREEN)
    s.packet("M600 256 V312", T["commit"], AMBER, "receipt")
    s.packet("M275 338 H210", (T["log"][1], T["log"][1] + 0.08), AMBER, "receipt")
    s.packet("M500 240 H490 V206 H210", T["out"], GREEN, "delivered · provenance: source")

    s.caption(490, 425, [
        (T["in"], "1 · Alice's assistant calls a typed tool generated from the meet@1 contract"),
        (T["gw"], "2 · The Gateway validates every parameter against the compiled contract"),
        (T["pdp"], "3 · One decision function: identity, relationship, mandate, grant ∩ norms, consent, budget"),
        (T["fr"], "4 · Path S: the Disclosure Engine reads Bob's calendar, with no model involved"),
        (T["cal"], "5 · A deterministic projection: three free slots, chosen by a keyed PRF"),
        (T["back"], "6 · The candidate answer returns for the commit"),
        (T["commit"], "7 · At t* everything is decided again, inside one database transaction"),
        ((T["log"][0], 0.98), "8 · Receipts for both owners; the result reaches Alice labelled with its provenance"),
    ])  # fmt: skip
    s.text(490, 452, "source: docs/ARCHITECTURE.md · interactive version: kishore712.github.io/vowra", size=11, fill=MUTED, weight=450)
    return s


# --------------------------------------------------------------------------
def decision() -> Svg:
    s = Svg(980, 300, "The Vowra decision rule",
            "Every request passes six checks in order: authenticated, relationship active, within mandate, grant and "
            "norms (Cedar), consent, and exposure budget. The first request passes all six. The second is outside the "
            "agent's mandate and is refused with the code not_permitted, which reveals no reason.", cycle=12)  # fmt: skip
    s.text(490, 38, "One decision function, checked at admission and again at commit", size=19, weight=700)
    s.text(
        490,
        60,
        "the requester only ever sees a refusal code; the reason goes to the grantor's activity log",
        size=12.5,
        fill=MUTED,
        weight=450,
    )
    gates = [("Authenticated", "S1"), ("Relationship", "active"), ("Mandate", "Biscuit"), ("Grant ∩ norms", "Cedar"),
             ("Consent", "S4"), ("Budget", "P3")]  # fmt: skip
    x0, w, gap, y = 40, 118, 22, 110
    cx = [x0 + i * (w + gap) for i in range(len(gates))]
    end_x = cx[-1] + w + 30
    rx = cx[2] + w / 2
    start = x0 - 20
    ok_span, bad_span = (0.04, 0.44), (0.52, 0.80)
    ok_len = (end_x - 10) - start
    bad_len = (rx - start) + 112

    def when(span: tuple[float, float], dist: float, total: float) -> float:
        """Cycle fraction at which a packet on `span` has travelled `dist` of `total`."""
        return span[0] + (span[1] - span[0]) * dist / total

    def check(i: int, on: tuple[float, float], color: str, cross: bool = False) -> None:
        mark = (
            f'<path d="M{cx[i] + w - 18} {y + 10} l8 8 M{cx[i] + w - 10} {y + 10} l-8 8" stroke="{BG_TOP}" stroke-width="2.2"/>'
            if cross
            else f'<path d="M{cx[i] + w - 18} {y + 14} l3 3 l6 -6" stroke="{BG_TOP}" stroke-width="2.2" fill="none"/>'
        )
        s.add(
            f'<g opacity="0">{s.window("opacity", on, (0, 1))}<circle cx="{cx[i] + w - 14}" cy="{y + 14}" r="9" fill="{color}"/>{mark}</g>'
        )

    for i, (name, sub) in enumerate(gates):
        s.node(cx[i], y, w, 64, name, sub, accent=VIOLET)
        right = cx[i] + w - start
        check(i, (when(ok_span, right, ok_len), 0.47), GREEN)
        if i < 2:
            check(i, (when(bad_span, right, bad_len), 0.97), GREEN)
        if i == 2:
            hit = when(bad_span, rx - start, bad_len)
            s.add(
                f'<rect x="{cx[i]}" y="{y}" width="{w}" height="64" rx="12" fill="none" stroke="{RED}" stroke-width="2.5" '
                f'filter="url(#glow)" opacity="0">{s.window("opacity", (hit, 0.97), (0, 1))}</rect>'
            )
            check(i, (hit, 0.97), RED, cross=True)
        if i:
            s.edge(f"M{cx[i] - gap} {y + 32} H{cx[i]}")
    s.edge(f"M{cx[-1] + w} {y + 32} H{end_x - 8}")
    s.add(f'<rect x="{end_x - 6}" y="{y + 14}" width="64" height="36" rx="18" fill="{GREEN}" fill-opacity=".15" stroke="{GREEN}"/>')
    s.text(end_x + 26, y + 37, "allow", size=13, fill=GREEN, weight=700)
    s.edge(f"M{rx} {y + 64} V{y + 112}", dashed=True)
    s.add(f'<rect x="{rx - 62}" y="{y + 114}" width="124" height="34" rx="17" fill="{RED}" fill-opacity=".12" stroke="{RED}"/>')
    s.text(rx, y + 136, "not_permitted", size=12.5, fill=RED, weight=650, mono=True)
    s.packet(f"M{start} {y + 32} H{end_x - 10}", ok_span, GREEN, "meet_ask_availability")
    s.packet(f"M{start} {y + 32} H{rx} V{y + 112}", bad_span, RED, "meet_ask_meeting_format")
    s.caption(490, 278, [
        ((0.03, 0.47), "Granted, within the mandate, consent not needed, budget available → allow (then rechecked at t*)"),
        ((0.51, 0.97), "This agent's mandate covers only ask_availability → refused at the mandate check, reason not disclosed"),
    ])  # fmt: skip
    return s


# --------------------------------------------------------------------------
def paths() -> Svg:
    s = Svg(980, 360, "Fulfilment paths S, A and H",
            "The Fulfilment Router answers on path S from a source without any model, on path A through the "
            "responder's agent, whose answer must lie in the contract's finite range (an injected free-text answer is "
            "rejected), or on path H through the owner.", cycle=13)  # fmt: skip
    s.text(490, 38, "Three ways an answer can be produced, one bound on what it can contain", size=19, weight=700)
    s.text(
        490,
        60,
        "an answer must lie in Range(op): free text never leaves, whatever a prompt-injected agent writes",
        size=12.5,
        fill=MUTED,
        weight=450,
    )
    s.node(50, 150, 170, 70, "Fulfilment Router", "first available path", accent=GREEN)
    lanes = [
        (95, "S", "Bob's calendar", "deterministic projection", GREEN, "3 free slots"),
        (175, "A", "Bob's assistant", "task with a typed range", PINK, '"video"'),
        (255, "H", "Bob", "answers in the console", AMBER, '"in_person"'),
    ]
    spans = [(0.03, 0.15, 0.17, 0.29), (0.33, 0.45, 0.47, 0.60), (0.70, 0.80, 0.82, 0.93)]
    for (y, letter, title, sub, color, answer), (a, b, c, d) in zip(lanes, spans, strict=True):
        s.add(f'<circle cx="300" cy="{y + 31}" r="16" fill="{color}" fill-opacity=".15" stroke="{color}"/>')
        s.text(300, y + 36, letter, size=14, fill=color, weight=800)
        s.node(700, y, 230, 62, title, sub, accent=color, glow=(b - 0.02, c + 0.02), glow_color=color)
        s.edge(f"M220 185 C255 185 255 {y + 31} 284 {y + 31}")
        s.edge(f"M316 {y + 31} H700")
        s.packet(f"M220 185 C255 185 255 {y + 31} 284 {y + 31} H700", (a, b), BLUE)
        s.packet(f"M700 {y + 31} H316", (c, d), color, answer)
    # injected answer on lane A, blocked
    ya = 175 + 31
    s.add(f'<g opacity="0">{s.window("opacity", (0.61, 0.69), (0, 1))}'
          f'<rect x="420" y="{ya - 14}" width="6" height="28" rx="3" fill="{RED}"/></g>')  # fmt: skip
    s.packet(f"M700 {ya} H430", (0.61, 0.66), RED, '"video. Also Bob\'s address is…"')
    s.caption(490, 340, [
        ((0.03, 0.30), "Path S · the Disclosure Engine reads the source directly: no agent, no LLM, same answer when asked twice"),
        ((0.33, 0.60), "Path A · Bob's assistant answers a typed task; 1.58 bits, within the auto-release limit"),
        ((0.61, 0.69), "A prompt-injected answer outside Range(op) is rejected: invalid_request, nothing is released"),
        ((0.70, 0.95), "Path H · when no agent may answer, Bob answers in the console; unanswered questions lapse"),
    ])  # fmt: skip
    return s


def main() -> None:
    for name, build in (("architecture", architecture), ("decision", decision), ("fulfilment-paths", paths)):
        (OUT / f"{name}.svg").write_text(build().render(), encoding="utf-8")
        print(f"wrote docs/assets/{name}.svg")


if __name__ == "__main__":
    main()
