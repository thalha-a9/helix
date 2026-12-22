"""
Helix: what a scan shows in the terminal while it runs, and after.

A scan has steps: the sweep over every site, a retry of sites that timed
out, a second attempt at sites that gave no clear answer, and the re-check
of every hit against made-up names. LiveView draws them from the scan's
events (helix_osint.checker, event_cb):

  live    a block of a few lines redrawn in place: the step, progress, speed,
          time left, how many sites are asked at once, hits so far and why
          sites gave no clear answer so far. Confirmed accounts are printed
          above the block as they pass the re-check, so they stay on screen.
  plain   one line per event, nothing redrawn, no colour: for logs, pipes,
          screen readers and terminals that cannot redraw (--plain, or when
          the output is not a terminal).
  quiet   nothing while the scan runs (--quiet).

An account is printed only after it passed the control probe and the local
verifier: never a hit that could still be dropped. Every piece of text that
came from a site is cleaned of escape codes before it is drawn; LiveView's
own cursor codes are written to the real stream, past the TerminalSafe
wrapper that would remove them.
"""

import os
import shutil
import sys
import time
from typing import Dict, List, Optional

from helix_osint.termsafe import clean

MODES = ("live", "plain", "quiet")
REDRAW_EVERY = 0.1
SUMMARY_ROWS = 10           # accounts named in the closing summary          # seconds between redraws of the live block
PLAIN_STEPS = 10            # progress lines per sweep in plain mode

STEP_NAMES = {
    "sweep":   "Asking every site",
    "retry":   "Asking again the sites that timed out",
    "second":  "Second attempt at sites with no clear answer",
    "recheck": "Re-checking hits with made-up names",
}

STEP_SHORT = {"sweep": "sweep", "retry": "retry", "second": "second attempt",
              "recheck": "re-check"}

# Short names for why a site gave no clear answer (checker.unanswered_kind)
KIND_NAMES = {
    "refused": "refused", "botcheck": "bot check", "timeout": "timed out",
    "rate": "rate limited", "server": "server error", "certificate": "bad certificate",
    "dns": "no such host", "connect": "no connection", "other": "other",
}


def choose_mode(stream, plain: bool = False, quiet: bool = False) -> str:
    if quiet:
        return "quiet"
    if plain or os.environ.get("TERM") == "dumb":
        return "plain"
    isatty = getattr(stream, "isatty", None)
    return "live" if isatty and isatty() else "plain"


def raw_stream(stream):
    """The stream under Helix's TerminalSafe wrapper, for LiveView's own codes."""
    return getattr(stream, "_stream", stream)


def duration(seconds: float) -> str:
    seconds = int(round(max(0.0, seconds)))
    if seconds < 60:
        return f"{seconds} s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m} min {s} s"
    h, m = divmod(m, 60)
    return f"{h} h {m} min"


def tally_text(tally: Dict[str, int], top: int = 4) -> str:
    items = sorted(((k, v) for k, v in tally.items() if v), key=lambda kv: -kv[1])
    if not items:
        return "none"
    shown = [f"{v:,} {KIND_NAMES.get(k, k)}" for k, v in items[:top]]
    rest = sum(v for _, v in items[top:])
    if rest:
        shown.append(f"{rest:,} other")
    return ", ".join(shown)


class LiveView:
    """Draws one scan. Feed it with event(e) (checker events) and result(r)
    (each site's first answer); call close() when the scan is done."""

    def __init__(self, stream=None, mode: str = "live", color: Optional[bool] = None,
                 verify=None, clock=time.monotonic, controls: int = 3, compact: bool = False):
        self.out = raw_stream(stream if stream is not None else sys.stdout)
        self.mode = mode if mode in MODES else "plain"
        if color is None:
            color = self.mode == "live" and not os.environ.get("NO_COLOR")
        self.color = color
        self.verify = verify        # extra per-hit check (the local verifier)
        self.clock = clock
        self.controls = controls
        self.compact = compact      # the result screen lists the accounts: only count and name them here
        self.step = ""
        self.step_total = 0
        self.total = 0
        self.done = 0
        self.limit = None
        self.tally: Dict[str, int] = {}
        self.hits = 0
        self.confirmed: List[dict] = []
        self.dropped: List[dict] = []
        self.started = clock()
        self.step_started = self.started
        self.step_times: List[tuple] = []      # (step, seconds)
        self._drawn = 0
        self._last_draw = 0.0
        self._plain_next = 0

    # colour, only Helix's own codes
    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def _width(self) -> int:
        return max(40, shutil.get_terminal_size((100, 20)).columns - 1)

    def _fit(self, line: str, visible: str) -> str:
        """Cut a line to the terminal width, by its visible length."""
        width = self._width()
        if len(visible) <= width:
            return line
        return visible[: width - 3] + "..."

    # events
    def event(self, e: dict) -> None:
        kind = e.get("type")
        if kind == "phase":
            self._phase(e.get("phase", ""), int(e.get("total") or 0))
        elif kind == "answer":
            self.result(e.get("result") or {})
            return
        elif kind == "hit":
            self.hits += 1
        elif kind == "confirmed":
            self._confirmed(e.get("result") or {})
        elif kind == "dropped":
            self._dropped(str(e.get("platform", "")), str(e.get("why", "")))
        elif kind == "speed":
            self.limit = e.get("limit")
        self._draw()

    def result(self, r: dict) -> None:
        """One site's first answer, for the progress count and the tally."""
        from helix_osint.checker import unanswered_kind
        self.done += 1
        why = unanswered_kind(r)
        if why:
            self.tally[why] = self.tally.get(why, 0) + 1
        self._draw()

    def progress(self, done: int, total: int) -> None:
        """Progress without per-site results (a caller's progress_cb)."""
        self.done, self.total = done, total
        self._draw()

    def _phase(self, phase: str, total: int) -> None:
        now = self.clock()
        if self.step:
            self.step_times.append((self.step, now - self.step_started))
        self.step_started = now
        if phase == "done":
            self.step = ""
            return
        self.step, self.step_total = phase, total
        if phase == "sweep":
            self.total = total
        if self.mode == "plain":
            if phase == "sweep":
                self._line(f"  Asking {total:,} sites")
            elif phase == "recheck":
                self._line(f"  Re-checking {total:,} hit(s), each against "
                           f"{self.controls} made-up names")
            else:
                self._line(f"  {STEP_NAMES.get(phase, phase)}: {total:,} sites")

    def _confirmed(self, r: dict) -> None:
        if self.verify is not None:
            why = self.verify(r)
            if why:
                self._dropped(str(r.get("platform", "")), why)
                return
        self.confirmed.append(r)
        name = clean(str(r.get("platform", "")))
        if self.compact:
            return
        url = clean(str(r.get("url", "")))
        visible = f"  [+] {name:<22} {url}"
        line = f"  {self._c('92', '[+]')} {self._c('1', f'{name:<22}')} {url}"
        self._above(self._fit(line, visible) if self.color else self._fit(visible, visible))

    def _dropped(self, name: str, why: str) -> None:
        self.dropped.append({"platform": name, "why": why})
        if self.compact:
            return
        text = f"  [-] {clean(name)}: not an account ({clean(why)[:70]})"
        self._above(self._c("2", self._fit(text, text)) if self.color else self._fit(text, text))

    # drawing
    def _line(self, text: str) -> None:
        if self.mode == "quiet":
            return
        self.out.write(text + "\n")
        self.out.flush()

    def _above(self, text: str) -> None:
        """A line that stays: printed above the live block."""
        if self.mode == "quiet":
            return
        if self.mode == "live":
            self._clear()
        self._line(text)
        if self.mode == "live":
            self._draw(force=True)

    def _clear(self) -> None:
        if self._drawn:
            self.out.write(f"\033[{self._drawn}F\033[J")
            self._drawn = 0

    def status(self, text: str) -> None:
        """What happens before and after the sweep, in one line: redrawn in
        place in a live terminal, printed once elsewhere."""
        if self.mode == "live":
            self._clear()
            width = self._width()
            text = clean(text)
            self.out.write(self._c("2", "  " + (text if len(text) + 2 <= width else text[: width - 5] + "...")) + "\n")
            self.out.flush()
            self._drawn = 1
        elif self.mode == "plain":
            self._line("  " + clean(text))

    def say(self, text: str) -> None:
        """A line that stays."""
        self._above("  " + clean(text))

    def _compact_block(self) -> List[str]:
        now, width = self.clock(), self._width()
        if self.step == "sweep" or not self.step:
            done, total = min(self.done, max(self.total, 1)), max(self.total, 1)
            rate = done / max(now - self.started, 1e-6)
            left = f", {duration((total - done) / rate)} left" if rate > 0 and done < total else ""
            count = f"{done:,} of {self.total:,} sites{left}"
            bar = max(8, min(30, width - len(count) - 8))
            filled = int(bar * done / total)
            first = f"  [{'#' * filled}{'.' * (bar - filled)}] {count}"
        elif self.step == "recheck":
            first = "  Checking the last accounts against made-up names"
        else:
            first = f"  Asking {self.step_total:,} sites a second time"
        head = f"  Found {len(self.confirmed):,}"
        names, room = [], width - len(head) - 2
        for r in reversed(self.confirmed):                  # the newest first
            name = clean(str(r.get("platform", "")))
            if len(", ".join(names + [name])) > room - 5:
                break
            names.append(name)
        more = ", ..." if len(names) < len(self.confirmed) else ""
        lines = [first, head + (": " + ", ".join(names) + more if names else "")]
        lines.append(f"  {len(self.dropped):,} dropped, {sum(self.tally.values()):,} sites gave no clear answer")
        return lines

    def block(self) -> List[str]:
        """The live block's lines, without colour."""
        if self.compact:
            return self._compact_block()
        now = self.clock()
        elapsed = max(now - self.started, 1e-6)
        lines = []
        if self.step == "sweep" or not self.step:
            total = max(self.total, 1)
            done = min(self.done, total)
            width = 24
            filled = int(width * done / total)
            bar = "#" * filled + "." * (width - filled)
            rate = done / elapsed
            left = (total - done) / rate if rate > 0 else 0
            pace = f", {self.limit} at once" if self.limit else ""
            lines.append(f"  [{bar}] {done:,} of {self.total:,} sites, "
                         f"{rate:,.0f} a second, {duration(left)} left{pace}")
        elif self.step == "recheck":
            lines.append(f"  {STEP_NAMES['recheck']}: {self.step_total:,} left, each against "
                         f"{self.controls} made-up names")
        else:
            lines.append(f"  {STEP_NAMES.get(self.step, self.step)}: {self.step_total:,} sites")
        being = max(0, self.hits - len(self.confirmed) - len(self.dropped))
        lines.append(f"  Hits {self.hits:,}: {len(self.confirmed):,} confirmed, "
                     f"{len(self.dropped):,} not accounts, {being:,} being checked")
        lines.append(f"  No clear answer so far: {tally_text(self.tally)}")
        return lines

    def _draw(self, force: bool = False) -> None:
        if self.mode == "quiet":
            return
        if self.mode == "plain":
            if self.step == "sweep" and self.total:
                step = self.total / PLAIN_STEPS
                if self.done >= self._plain_next * step and self._plain_next <= PLAIN_STEPS:
                    if self._plain_next:
                        self._line(f"  {self.done:,} of {self.total:,} sites "
                                   f"({100 * self.done // self.total}%)")
                    self._plain_next += 1
            return
        now = self.clock()
        if not force and now - self._last_draw < REDRAW_EVERY:
            return
        self._last_draw = now
        self._clear()
        lines = [self._fit(l, l) for l in self.block()]
        text = "\n".join(self._c("2", l) if i else l for i, l in enumerate(lines))
        self.out.write(text + "\n")
        self.out.flush()
        self._drawn = len(lines)

    def close(self) -> None:
        """End the view: the live block is replaced by one line that stays."""
        if self.step:
            self.step_times.append((self.step, self.clock() - self.step_started))
            self.step = ""
        if self.mode == "quiet":
            return
        if self.mode == "live":
            self._clear()
        if self.compact:
            return
        took = duration(self.clock() - self.started)
        self._line(f"  Done in {took}: {self.total:,} sites, "
                   f"{len(self.confirmed):,} account(s) confirmed, "
                   f"{len(self.dropped):,} hit(s) were not accounts.")


def summary_lines(found: List[dict], unanswered: Dict[str, int], step_times: List[tuple],
                  total_seconds: float, color: bool = True) -> List[str]:
    """The closing summary: each account with its grade and the reason for it,
    why sites gave no clear answer, and where the time went."""
    def c(code, text):
        return f"\033[{code}m{text}\033[0m" if color else text

    lines = [""]
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    grades = {g: 0 for g in order}
    for r in found:
        g = str(r.get("identity_confidence") or "LOW").upper()
        grades[g if g in grades else "LOW"] += 1
    lines.append(c("1", f"  Summary: {len(found)} account(s), HIGH {grades['HIGH']}, "
                       f"MEDIUM {grades['MEDIUM']}, LOW {grades['LOW']}"))
    tied = sorted((r for r in found
                   if str(r.get("identity_confidence") or "LOW").upper() in ("HIGH", "MEDIUM")),
                  key=lambda r: (order[str(r.get("identity_confidence")).upper()],
                                 str(r.get("platform", "")).lower()))
    if tied:
        width = min(24, max(len(clean(str(r.get("platform", "")))) for r in tied))
        for r in tied[:SUMMARY_ROWS]:
            grade = str(r.get("identity_confidence")).upper()
            why = "; ".join(clean(str(e)) for e in (r.get("evidence") or [])[:2])
            name = clean(str(r.get("platform", "")))[:width]
            lines.append(f"    {name:<{width}}  {c('92' if grade == 'HIGH' else '93', f'{grade:<6}')}  {why}")
        if len(tied) > SUMMARY_ROWS:
            lines.append(c("2", f"    and {len(tied) - SUMMARY_ROWS} more in the report"))
    elif found:
        lines.append(c("2", "    Every account matches by username only: nothing yet ties them "
                            "to one person."))
    if unanswered:
        total = sum(unanswered.values())
        lines.append(f"  No clear answer: {total:,} sites ({tally_text(unanswered, top=5)}).")
        lines.append(c("2", "    A site with no clear answer is not a site without an account."))
    if step_times:
        parts = [f"{STEP_SHORT.get(s, s)} {duration(t)}" for s, t in step_times if t >= 0.5]
        lines.append(c("2", f"  Time: {', '.join(parts)}; {duration(total_seconds)} in all."))
    return lines
