"""
Helix: the result of a scan on one screen, and a way to look around in it.

  result()   the answer first: who the accounts probably belong to, with the
             reasons, then what could not be told, then where the files are.
             Written to fit a phone (54 columns, about 30 rows) and any wider
             terminal.
  spoken()   the same in whole sentences, one fact per line, no columns: for
             screen readers (--accessible).
  Menu       after a scan in a terminal: open a person, a list or a file by
             typing its number or letter and Enter. No keys are captured, so
             it works the same in every terminal and with a screen reader.

Rules kept by the tests: no line is wider than the terminal, a state is always
a word and never only a colour, and every text from a site is cleaned of
escape codes before it is shown.
"""

import json
import os
import re
import shutil
import sys
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

from helix_osint import people as peoplelib
from helix_osint.live import duration, raw_stream, tally_text  # noqa: F401  (raw_stream: used by cli)
from helix_osint.termsafe import clean

THEMES = {
    #               good  maybe  heading  quiet  problem
    "normal":      ("92", "93", "1", "2", "91"),
    "contrast":    ("1", "1", "1", "0", "1"),       # bold and plain only
    "colorblind":  ("94", "93", "1", "2", "95"),    # blue, yellow, magenta
    "none":        ("", "", "", "", ""),
}
_ROLE = {"good": 0, "maybe": 1, "head": 2, "quiet": 3, "bad": 4}
MIN_WIDTH, MAX_WIDTH = 38, 96


# Settings that are remembered

def settings_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return Path(os.environ.get("HELIX_SETTINGS") or os.path.join(base, "helix", "settings.json"))


def load_settings() -> dict:
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_setting(key: str, value) -> bool:
    data = load_settings()
    data[key] = value
    try:
        path = settings_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return True
    except OSError:
        return False


# Drawing

def _links_work(stream) -> bool:
    """Terminals known to open an OSC 8 link; the others get plain names."""
    if not (hasattr(stream, "isatty") and stream.isatty()) or os.environ.get("TERM") == "dumb":
        return False
    e = os.environ
    return (e.get("TERM_PROGRAM", "") in ("iTerm.app", "WezTerm", "vscode", "ghostty", "Hyper", "rio")
            or bool(e.get("WT_SESSION") or e.get("KITTY_WINDOW_ID") or e.get("KONSOLE_VERSION"))
            or (e.get("VTE_VERSION", "0").isdigit() and int(e.get("VTE_VERSION", "0")) >= 5000))


class Pen:
    """Colour and links, or neither."""

    def __init__(self, theme: str = "normal", links: bool = False):
        self.codes = THEMES.get(theme, THEMES["normal"])
        self.links = links

    def __call__(self, role: str, text: str) -> str:
        code = self.codes[_ROLE[role]]
        return f"\033[{code}m{text}\033[0m" if code and text else text

    def link(self, text: str, url: str) -> str:
        url = url or ""
        if not self.links or clean(url) != url or not re.match(r"^https?://[!-~]+$", url):
            return text
        return f"\033]8;;{url}\033\\{text}\033]8;;\033\\"


def pick_theme(stream, asked: str = "") -> str:
    """NO_COLOR and TERM=dumb win over a remembered theme, not over one typed
    on the command line."""
    if asked:
        return asked
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return "none"
    if not (hasattr(stream, "isatty") and stream.isatty()):
        return "none"
    saved = load_settings().get("theme")
    return saved if saved in THEMES else "normal"


def width_of(columns: Optional[int] = None) -> int:
    columns = columns or shutil.get_terminal_size((80, 24)).columns
    return max(MIN_WIDTH, min(MAX_WIDTH, columns - 1))


def _s(text, limit: int = 0) -> str:
    text = " ".join(clean(str(text or "")).split())
    return text if not limit or len(text) <= limit else text[: max(1, limit - 3)].rstrip() + "..."


def is_terminal(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def fit(line: str, width: int) -> List[str]:
    """A line of the detailed output, wrapped with its own indent."""
    line = clean(line).rstrip()
    if len(line) <= width:
        return [line]
    indent = min(8, len(line) - len(line.lstrip()))
    rows = textwrap.wrap(line.strip(), width, initial_indent=" " * indent, subsequent_indent=" " * (indent + 2),
                         break_on_hyphens=False)
    return rows


def _wrap(text: str, width: int, indent: int) -> List[str]:
    pad = " " * indent
    return textwrap.wrap(_s(text), width, initial_indent=pad, subsequent_indent=pad,
                         break_on_hyphens=False) or []


def many(n: int, one: str, more: str = "") -> str:
    return f"{n:,} {one if n == 1 else more or one + 's'}"


# What a scan found, in the shape both views use

def view(username: str = "", email: str = "", people: Optional[dict] = None, found: Optional[List[dict]] = None,
         summary: Optional[dict] = None, tally: Optional[Dict[str, int]] = None, seconds: float = 0,
         directories: Optional[List[dict]] = None, address: str = "", files: Optional[Dict[str, str]] = None,
         notes: Optional[List[str]] = None, guessed_from: str = "", quick: bool = False,
         log: str = "", timeline: Optional[List[str]] = None) -> dict:
    people = people or {"people": [], "unknown": [], "same_page": {}}
    by = {r["platform"]: r for r in found or []}
    groups = [p for p in people["people"] if len(p["accounts"]) > 1 or any(
        by.get(a["platform"], {}).get("email_tied") for a in p["accounts"])]
    alone = [p for p in people["people"] if p not in groups]
    return {"username": username, "email": email, "rarity": people.get("username"), "groups": groups, "alone": alone,
            "unknown": [by.get(n, {"platform": n, "url": ""}) for n in people["unknown"]],
            "found": found or [], "summary": summary or {}, "tally": tally or {}, "seconds": seconds,
            "directories": directories or [], "address": address, "files": files or {}, "notes": notes or [],
            "guessed_from": guessed_from, "quick": quick, "log": log, "timeline": timeline or [],
            "same_page": people.get("same_page") or {}}


def _verdict(p: dict) -> tuple:
    if len(p["accounts"]) == 1:
        return "good", "OWNS THE ADDRESS"
    return ("good", "PROBABLY ONE PERSON") if p["sure"] == peoplelib.PROBABLY else ("maybe", "MAY BE ONE PERSON")


def _top(v: dict) -> List[str]:
    s, out = v["summary"], []
    if v["username"]:
        n = len(v["found"])
        if not n and s.get("attempted") and not s.get("answered"):
            return ["Nothing was checked: no site answered. Check the connection or the proxy."]
        out.append(f"{many(n, 'account')} on {s.get('attempted', 0):,} sites in {duration(v['seconds'])}"
                   if n else f"No account on the {s.get('answered', 0):,} sites that answered")
        r = v["rarity"]
        if r and n > 1:
            out.append({"common": "A common name: most of these will be different people.",
                        "uncommon": "An uncommon name.", "rare": "A rare name."}[r["level"]])
    return out


def _why(a: dict) -> str:
    return "; ".join(_s(w) for w in a["why"][:2]) or "same name"


def _unanswered(v: dict) -> str:
    n = v["summary"].get("unanswered", 0)
    if not n:
        return ""
    why = f" ({tally_text(v['tally'], top=2)})" if any((v["tally"] or {}).values()) else ""
    return f"No clear answer from {many(n, 'site')}{why}. An account there would not show."


def result(v: dict, width: int, pen: Pen, groups: int = 3, each: int = 4) -> List[str]:
    """The one-screen answer."""
    out: List[str] = [""]
    title = v["username"] or v["email"]
    out.append("  " + pen("head", _s(title, width - 2)))
    if v["guessed_from"]:
        out += [pen("quiet", x) for x in _wrap(v["guessed_from"], width, 2)]
    for line in _top(v):
        out += _wrap(line, width, 2)

    if v["email"]:
        out += [""] + _email_block(v, width, pen)

    for i, p in enumerate(v["groups"][:groups], 1):
        role, word = _verdict(p)
        out.append("")
        head = f"  {i}  {word}"
        tail = many(len(p["accounts"]), "account")
        out.append(f"  {i}  " + pen(role, word) + (f"  {tail}" if len(head) + len(tail) + 2 <= width else ""))
        out += [pen("head", x) for x in _wrap(peoplelib.headline(p), width, 5)]
        out += _account_rows(p["accounts"][:each], width, pen)
        if len(p["accounts"]) > each:
            out.append(pen("quiet", f"     and {len(p['accounts']) - each} more"))
    if len(v["groups"]) > groups:
        out += ["", pen("quiet", f"  and {many(len(v['groups']) - groups, 'smaller group')}: type l for the list")]

    if v["alone"]:
        out += ["", "  p  " + pen("maybe", "SAY WHO THEY ARE") + f"  {many(len(v['alone']), 'profile')}"]
        out += _names([f"{_s(p['name'], 24)} ({_s(p['accounts'][0]['platform'], 18)})" for p in v["alone"]], width, 5, 2)
    if v["unknown"]:
        out += ["", "  ?  " + pen("quiet", "NOT ENOUGH TO SAY") + f"  {many(len(v['unknown']), 'account')}"]
        out += _names([_s(r["platform"], 24) for r in v["unknown"]], width, 5, 2)
    gap = _unanswered(v)
    if gap:
        out += [""] + [pen("quiet", x) for x in _wrap(gap, width, 2)]
    for note in v["notes"][:2]:
        out += [pen("bad", x) for x in _wrap("Note: " + note, width, 2)]
    if len(v["notes"]) > 2:
        out.append(pen("quiet", f"  and {many(len(v['notes']) - 2, 'more note')}: type n"))
    return out


def _account_rows(accounts: List[dict], width: int, pen: Pen, urls: bool = False) -> List[str]:
    out = []
    longest = max((len(_s(a["platform"])) for a in accounts), default=0)
    col = min(longest, 22, max(10, width // 3))
    for a in accounts:
        name = _s(a["platform"], col)
        room = width - 5 - col - 2
        shown = pen.link(name, a["url"]) + " " * (col - len(name))
        reasons = textwrap.wrap(_why(a), max(12, room), break_on_hyphens=False) or [""]
        if not urls and len(reasons) > 2:
            reasons = reasons[:1] + [_s(" ".join(reasons[1:]), room)]
        out.append(f"     {shown}  {pen('quiet', reasons[0])}".rstrip())
        out += [" " * (7 + col) + pen("quiet", x) for x in reasons[1:]]
        if urls:
            out += _url(a["url"], width, 7)
    return out


def _url(url: str, width: int, indent: int) -> List[str]:
    """An address is never cut: it is broken over lines when it must be."""
    url = clean(url or "")
    room = width - indent
    return [" " * indent + url[i:i + room] for i in range(0, len(url), room)] if url else []


def _names(names: List[str], width: int, indent: int, rows: int) -> List[str]:
    """As many names as fit in `rows` lines, then "and N more"."""
    room = (width - indent) * rows - 16
    shown, used = [], 0
    for n in names:
        if used + len(n) + 2 > room and shown:
            break
        shown.append(n)
        used += len(n) + 2
    left = len(names) - len(shown)
    text = ", ".join(shown) + (f" and {left:,} more" if left else "")
    return _wrap(text, width, indent)


def _email_block(v: dict, width: int, pen: Pen) -> List[str]:
    out = []
    if v["username"]:
        out.append("  " + pen("head", _s(v["email"], width - 2)))
    if v["address"]:
        out += _wrap(v["address"][:1].upper() + v["address"][1:] + ".", width, 2)
    owner, anyone, unknown = _directory_rows(v)
    if owner:
        out += _wrap("Confirmed by its owner: " + ", ".join(owner) + ".", width, 2)
    if anyone:
        out += _wrap("Anyone can write these: " + ", ".join(anyone) + ".", width, 2)
    if v["directories"] and not owner and not anyone:
        out += _wrap(f"In none of the {len(v['directories']) - len(unknown)} public directories that answered.", width, 2)
    if unknown:
        out += [pen("quiet", x) for x in _wrap("Not checked: " + ", ".join(unknown) + ".", width, 2)]
    return out


def _directory_rows(v: dict) -> tuple:
    owner, anyone, unknown = [], [], []
    for row in v["directories"]:
        if row["status"].startswith("not checked"):
            unknown.append(row["directory"])
        for f in row["found"][:1]:
            says = f["says"].get("username") or f["says"].get("name") or ""
            (owner if row["written_by"] == "owner" else anyone).append(
                f["platform"] + (f" ({_s(says, 30)})" if says else ""))
    return owner, anyone, unknown


# One thing at a time

def person_page(p: dict, number, width: int, pen: Pen) -> List[str]:
    role, word = _verdict(p) if len(p["accounts"]) > 1 or number else ("maybe", "ON ITS OWN")
    out = ["", f"  {pen(role, word)}"]
    out += [pen("head", x) for x in _wrap(peoplelib.headline(p), width, 2)]
    if len(p["names"]) > 1:
        out += _wrap("Also called: " + ", ".join(p["names"][1:6]), width, 2)
    if p["bio"]:
        out += _wrap(f'Says: "{_s(p["bio"], 240)}"', width, 2)
    for e in p["emails"]:
        out += _wrap(f"Shows the address {e}", width, 2)
    if p["links"]:
        out.append("  Links to:")
        for link in p["links"][:6]:
            out += _url(link, width, 4)
    out.append("")
    out += _account_rows(p["accounts"], width, pen, urls=True)
    against = [d for t in p["ties"] for d in t["differs"]]
    for d in dict.fromkeys(against):
        out += [pen("bad", x) for x in _wrap("But: " + d, width, 2)]
    if len(p["accounts"]) > 1:
        out += [""] + [pen("quiet", x) for x in _wrap(
            "From what the profiles say about themselves. A profile can be copied: check before you act on it.", width, 2)]
    return out


def account_list(rows: List[dict], width: int, title: str, pen: Pen) -> List[str]:
    out = [""] + [pen("head", x) for x in _wrap(title, width, 2)]
    for r in rows:
        name, url = _s(r["platform"], width - 4), clean(r.get("url") or "")
        if 4 + 24 + len(url) <= width and len(name) <= 22:
            out.append(f"    {name:<22}  {url}")
        else:
            out += [f"    {name}"] + _url(url, width, 6)
    return out


def directory_page(v: dict, width: int, pen: Pen) -> List[str]:
    out = [""] + [pen("head", x) for x in _wrap(f"What is public about {_s(v['email'], width - 4)}", width, 2)]
    for row in v["directories"]:
        who = "confirmed by the owner" if row["written_by"] == "owner" else "anyone can write this"
        status = row["status"] if row["status"] != "none" else "nothing"
        out += ["", "  " + pen("good" if row["found"] else "quiet", _s(row["directory"]))
                + pen("quiet", f"  {status if not row['found'] else who}")]
        for f in row["found"]:
            for key, value in f["says"].items():
                if key == "avatar":
                    continue
                text = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
                out += _wrap(f"{ {'code': 'picture code', 'made': 'since', 'emails': 'on the same key'}.get(key, key)}: {text}",
                             width, 4)
            out += _url(f["url"], width, 4)
    return out


# For screen readers

def spoken(v: dict) -> List[str]:
    out = [f"Result for {_s(v['username'] or v['email'])}."]
    if v["guessed_from"]:
        out.append(_s(v["guessed_from"]))
    out += [x if x.endswith(".") else x + "." for x in _top(v)]
    if v["email"]:
        if v["address"]:
            out.append(f"{_s(v['email'])} is {v['address']}.")
        owner, anyone, unknown = _directory_rows(v)
        if owner:
            out.append(f"Confirmed by the owner of the address: {', '.join(owner)}.")
        if anyone:
            out.append(f"Found, but anyone can write these: {', '.join(anyone)}.")
        if unknown:
            out.append(f"Not checked: {', '.join(unknown)}.")
    n = len(v["groups"])
    if v["username"] and not n and v["found"]:
        out.append("Nothing ties any of these accounts to each other.")
    for i, p in enumerate(v["groups"], 1):
        sure = "the owner of the address" if len(p["accounts"]) == 1 else p["sure"]
        out.append(f"Group {i} of {n}: {sure}, {many(len(p['accounts']), 'account')}.")
        if p["name"]:
            out.append(f"Name given: {_s(peoplelib.headline(p))}.")
        for a in p["accounts"]:
            out.append(f"{_s(a['platform'])}: {_why(a)}.")
    if v["alone"]:
        out.append(f"{many(len(v['alone']), 'profile')} {'says' if len(v['alone']) == 1 else 'say'} who they are "
                   "but could not be tied to another account.")
    if v["unknown"]:
        out.append(f"{many(len(v['unknown']), 'account')} with the same name and nothing else to go on.")
    gap = _unanswered(v)
    if gap:
        out.append(gap)
    out += [f"Note: {_s(x)}." for x in v["notes"]]
    return out


def full_lists(v: dict, width: int, pen: Pen) -> List[str]:
    """Every account with its address: for output nobody can type into."""
    out = []
    for i, p in enumerate(v["groups"], 1):
        out += account_list(p["accounts"], width, f"Group {i}: {_s(peoplelib.headline(p), width - 14)}", pen)
    if v["alone"]:
        out += account_list([a for p in v["alone"] for a in p["accounts"]], width, "Say who they are", pen)
    if v["unknown"]:
        out += account_list(v["unknown"], width, "Not enough to say", pen)
    return out


# Looking around

class Menu:
    """Type a number or a letter, then Enter. Empty line or q ends it."""

    def __init__(self, v: dict, out, pen: Pen, accessible: bool = False, read=None, open_file=None, height: int = 0):
        self.v, self.out, self.pen, self.accessible = v, out, pen, accessible
        self.read = read or self._read
        self.open_file = open_file
        self.height = height or shutil.get_terminal_size((80, 24)).lines

    def _read(self, prompt: str) -> str:
        self.out.write(prompt)
        self.out.flush()
        line = sys.stdin.readline()
        if not line:
            raise EOFError
        return line

    def choices(self) -> List[tuple]:
        v, out = self.v, []
        if v["groups"]:
            out.append(("1" if len(v["groups"]) == 1 else f"1 to {len(v['groups'])}", "open a group"))
        if v["email"] and v["directories"]:
            out.append(("e", "the email address"))
        if v["alone"]:
            out.append(("p", "profiles that say who they are"))
        if v["unknown"]:
            out.append(("?", "accounts with nothing to go on"))
        if len(v["groups"]) > 3:
            out.append(("l", "list of groups"))
        if v["timeline"]:
            out.append(("t", "time line"))
        if "graph" in v["files"]:
            out.append(("g", "open the graph"))
        if "report" in v["files"]:
            out.append(("r", "open the report"))
        if v["notes"] or v["log"]:
            out.append(("n", "notes and all details"))
        out += [("f", "where the files are"), ("q", "quit")]
        return out

    def prompt_lines(self, width: int) -> List[str]:
        if self.accessible:
            return ["What next? Type a choice and press Enter."] + [
                f"{k}: {what}." for k, what in self.choices()]
        items, lines, line = [f"{k} {what}" for k, what in self.choices()], [], ""
        for it in items:
            if line and len(line) + 3 + len(it) > width - 2:
                lines.append(line)
                line = ""
            line = f"{line}   {it}" if line else it
        return ["  " + self.pen("quiet", x) for x in lines + [line]]

    def _show(self, lines: List[str]) -> None:
        """A page at a time, so nothing scrolls away unread."""
        step = max(10, self.height - 3)
        i = 0
        while i < len(lines):
            self.out.write("\n".join(lines[i:i + step]) + "\n")
            i += step
            if i < len(lines) and not self.accessible:
                try:
                    if self.read(f"  {len(lines) - i} more lines. Enter to go on, q to stop: ").strip().lower() == "q":
                        break
                except (EOFError, KeyboardInterrupt):
                    break
        self.out.flush()

    def page(self, key: str, width: int) -> Optional[List[str]]:
        v, pen = self.v, self.pen
        if key.isdigit() and 1 <= int(key) <= len(v["groups"]):
            return person_page(v["groups"][int(key) - 1], int(key), width, pen)
        if key == "?" and v["unknown"]:
            return account_list(v["unknown"], width, "Same name, nothing else to go on", pen)
        if key == "p" and v["alone"]:
            out = [""] + [pen("head", x) for x in _wrap("Say who they are, tied to nothing else", width, 2)]
            for p in v["alone"]:
                a = p["accounts"][0]
                out += _wrap(f"{peoplelib.headline(p)} ({a['platform']})", width, 4) + _url(a["url"], width, 6)
            return out
        if key == "l":
            return [""] + [x for i, p in enumerate(v["groups"], 1) for x in _wrap(
                f"{i}  {_verdict(p)[1].lower()}, {many(len(p['accounts']), 'account')}: {peoplelib.headline(p)}", width, 2)]
        if key == "e" and v["directories"]:
            return directory_page(v, width, pen)
        if key == "t" and v["timeline"]:
            return ["", "  " + pen("head", "Time line")] + [x for t in v["timeline"] for x in _wrap(t, width, 4)]
        if key == "n" and (v["notes"] or v["log"]):
            out = [""] + [x for n in v["notes"] for x in _wrap("Note: " + n, width, 2)]
            for line in v["log"].splitlines():
                out += fit(line, width)
            return out
        if key == "f":
            out = ["", "  " + pen("head", "Files")]
            for kind, path in v["files"].items():
                out += [f"    {kind}"] + _url(path, width, 6)
            return out
        return None

    def run(self) -> None:
        while True:
            width = width_of()
            self.out.write("\n" + "\n".join(self.prompt_lines(width)) + "\n")
            try:
                key = self.read("  > " if not self.accessible else "Your choice: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                self.out.write("\n")
                return
            if key in ("", "q", "quit", "exit"):
                return
            kind = {"g": "graph", "r": "report"}.get(key)
            if kind and kind in self.v["files"]:
                path = self.v["files"][kind]
                if self.open_file and self.open_file(path):
                    self.out.write(f"  Opened the {kind}.\n")
                else:
                    self.out.write(f"  No browser could be opened here. The {kind} is this file:\n"
                                   + "\n".join(_url(path, width, 4)) + "\n")
                continue
            lines = self.page(key, width)
            if lines is None:
                self.out.write(f"  Nothing under {_s(key, 20)!r}. Type one of the choices below.\n")
                continue
            if self.accessible:
                lines = [x.strip() for x in lines if x.strip()]
            self._show(lines)


# What the older, detailed output says while the new screen waits

class Backstage:
    """Stands in for standard output while the scan's detailed messages are
    printed: keeps them for the details page, passes the name of the current
    step on, and collects the warnings."""

    _CODES = re.compile(r"\x1b\[[0-9;]*m")

    def __init__(self, on_step=None):
        self.text: List[str] = []
        self.notes: List[str] = []
        self.on_step = on_step
        self._line = ""

    def write(self, text) -> int:
        text = str(text)
        self._line += text
        while "\n" in self._line:
            line, self._line = self._line.split("\n", 1)
            self._take(line)
        return len(text)

    def _take(self, line: str) -> None:
        line = clean(self._CODES.sub("", line.split("\r")[-1])).rstrip()
        self.text.append(line)
        m = re.match(r"\s*\[(!|\*)\]\s*(.+)", line)
        if m and m.group(1) == "!":
            self.notes.append(_s(m.group(2)))
        elif m and self.on_step:
            self.on_step(_s(m.group(2)))

    def log(self) -> str:
        return re.sub(r"\n{3,}", "\n\n", "\n".join(self.text)).strip("\n")

    def last_words(self) -> List[str]:
        """What to show when the scan stopped early: from the last warning."""
        for i in range(len(self.text) - 1, -1, -1):
            if "[!]" in self.text[i]:
                return [x for x in self.text[i:] if x.strip()]
        return [x for x in self.text if x.strip()][-3:]

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False
