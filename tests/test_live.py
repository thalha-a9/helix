"""The terminal view of a running scan (helix_osint.live)."""

import io

from helix_osint import live


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def screen(text):
    """What a terminal shows after `text`: each cursor-up-and-clear removes
    that many lines from the bottom."""
    import re
    lines = []
    for part in re.split(r"(\x1b\[\d+F\x1b\[J)", text):
        m = re.fullmatch(r"\x1b\[(\d+)F\x1b\[J", part)
        if m:
            del lines[len(lines) - int(m.group(1)):]
        else:
            lines.extend(part.split("\n")[:-1] if part.endswith("\n") else part.split("\n"))
    return lines


class TTY(io.StringIO):
    def isatty(self):
        return True


def feed(view, clock, hits=("GitHub",), dropped=("Catchall",)):
    view.event({"type": "phase", "phase": "sweep", "total": 10})
    for i in range(10):
        clock.t += 1
        name = (list(hits) + list(dropped) + [f"S{i}"] * 10)[i]
        found = name in hits or name in dropped
        r = {"platform": name, "url": f"https://{name.lower()}.example/jane", "found": found,
             "error": None if i % 3 else None, "status_code": 403 if i == 9 else 404}
        view.event({"type": "answer", "result": r})
        if found:
            view.event({"type": "hit", "platform": name})
    view.event({"type": "phase", "phase": "recheck", "total": 2})
    clock.t += 3
    for name in hits:
        view.event({"type": "confirmed", "result": {"platform": name,
                                                     "url": f"https://{name.lower()}.example/jane"}})
    for name in dropped:
        view.event({"type": "dropped", "platform": name, "why": "also finds made-up names"})
    view.event({"type": "phase", "phase": "done", "total": 10})
    view.close()


def test_the_mode_follows_the_output_and_the_flags(monkeypatch):
    monkeypatch.delenv("TERM", raising=False)
    assert live.choose_mode(TTY()) == "live"
    assert live.choose_mode(io.StringIO()) == "plain"          # a pipe or a file
    assert live.choose_mode(TTY(), plain=True) == "plain"
    assert live.choose_mode(TTY(), quiet=True) == "quiet"
    monkeypatch.setenv("TERM", "dumb")
    assert live.choose_mode(TTY()) == "plain"


def test_plain_mode_writes_one_line_per_step_and_account_and_nothing_else():
    out, clock = io.StringIO(), Clock()
    view = live.LiveView(out, mode="plain", clock=clock)
    feed(view, clock)
    text = out.getvalue()
    assert "\x1b" not in text                                   # no colour, no cursor codes
    assert "Asking 10 sites" in text
    assert "Re-checking 2 hit(s), each against 3 made-up names" in text
    assert "[+] GitHub" in text and "https://github.example/jane" in text
    assert "[-] Catchall: not an account (also finds made-up names)" in text
    assert "[+] Catchall" not in text
    assert text.rstrip().endswith("1 account(s) confirmed, 1 hit(s) were not accounts.")
    assert [s for s, _ in view.step_times] == ["sweep", "recheck"]
    assert view.step_times[0][1] == 10 and view.step_times[1][1] == 3


def test_quiet_mode_writes_nothing():
    out, clock = io.StringIO(), Clock()
    view = live.LiveView(out, mode="quiet", clock=clock)
    feed(view, clock)
    assert out.getvalue() == ""
    assert [r["platform"] for r in view.confirmed] == ["GitHub"]


def test_live_mode_redraws_its_block_and_keeps_accounts_above_it():
    out, clock = TTY(), Clock()
    view = live.LiveView(out, mode="live", color=False, clock=clock)
    feed(view, clock)
    text = out.getvalue()
    assert "\x1b[3F\x1b[J" in text                              # the block is redrawn in place
    assert "10 of 10 sites" in text
    assert "No clear answer so far: 1 refused" in text
    # On screen at the end: the account and the dropped hit stay, the live
    # block is gone, and the closing line is last.
    shown = screen(text)
    assert any("[+] GitHub" in l for l in shown)
    assert any("[-] Catchall" in l for l in shown)
    assert not any("No clear answer so far" in l for l in shown)
    assert shown[-1].startswith("  Done in 13 s")


def test_an_account_the_local_verifier_would_drop_is_never_shown():
    out, clock = io.StringIO(), Clock()
    view = live.LiveView(out, mode="plain", clock=clock,
                         verify=lambda r: "heuristic: login wall" if r["platform"] == "GitHub" else "")
    feed(view, clock)
    text = out.getvalue()
    assert "[+] GitHub" not in text
    assert "[-] GitHub: not an account (heuristic: login wall)" in text
    assert view.confirmed == [] and len(view.dropped) == 2


def test_text_from_a_site_cannot_move_the_cursor_or_clear_the_screen():
    out, clock = TTY(), Clock()
    view = live.LiveView(out, mode="live", color=False, clock=clock)
    view.event({"type": "phase", "phase": "sweep", "total": 1})
    view.event({"type": "confirmed", "result": {"platform": "Evil\x1b[2J\x1b]0;owned\x07",
                                                "url": "https://x.example/\x1b[1A"}})
    text = out.getvalue()
    for bad in ("\x1b[2J", "\x1b]0;", "\x07", "\x1b[1A"):
        assert bad not in text
    assert "[+] Evil" in text


def test_the_summary_counts_grades_and_names_only_the_tied_accounts():
    found = [{"platform": "GitHub", "identity_confidence": "HIGH",
              "evidence": ["same avatar as GitLab", "bio cross-link with GitLab", "x"]},
             {"platform": "GitLab", "identity_confidence": "MEDIUM", "evidence": ["same avatar as GitHub"]},
             {"platform": "Steam", "identity_confidence": "LOW", "evidence": ["same username"]}]
    lines = live.summary_lines(found, {"refused": 5, "botcheck": 2}, [("sweep", 190.2), ("recheck", 9)],
                               203, color=False)
    text = "\n".join(lines)
    assert "Summary: 3 account(s), HIGH 1, MEDIUM 1, LOW 1" in text
    assert "GitHub  HIGH    same avatar as GitLab; bio cross-link with GitLab" in text
    assert "Steam" not in text
    assert "No clear answer: 7 sites (5 refused, 2 bot check)." in text
    assert "Time: sweep 3 min 10 s, re-check 9 s; 3 min 23 s in all." in text
    only_low = "\n".join(live.summary_lines([found[2]], {}, [], 5, color=False))
    assert "nothing yet ties them to one person" in only_low


def test_durations_read_plainly():
    assert live.duration(5.4) == "5 s"
    assert live.duration(193) == "3 min 13 s"
    assert live.duration(3725) == "1 h 2 min"
