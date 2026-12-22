"""The one-screen result, the spoken view, the menu, and the settings."""

import io
import json
import re

import pytest

from helix_osint import cli, many, people, screen

CODES = re.compile(r"\x1b\]8;;.*?\x1b\\|\x1b\[[0-9;]*m")


def account(site, **says):
    return {"platform": site, "url": f"https://{site.lower().replace(' ', '')}.example/a/very/long/path/to/the/profile/of/jane",
            "found": True, "profile": {**says, "compared": True}}


def a_view(**more):
    found = [account("Alpha", name="Jane Roe", code="c" * 32), account("Beta", code="c" * 32, place="Pune"),
             account("Gamma", name="Pat Smith"), *[account(f"Quiet site {i}") for i in range(40)]]
    base = dict(username="jane", people=people.group(found, "jane"), found=found, seconds=61,
                summary={"attempted": 900, "answered": 850, "unanswered": 50}, tally={"bot check": 30, "timeout": 20},
                files={"folder": "results/jane", "graph": "results/jane/g.html"}, log="  step one\n" + "x" * 300)
    base.update(more)
    return screen.view(**base)


@pytest.mark.parametrize("width", [38, 54, 80, 96])
def test_no_line_is_wider_than_the_terminal_and_the_answer_fits_a_phone(width):
    v = a_view()
    lines = [CODES.sub("", x) for x in screen.result(v, width, screen.Pen("normal", links=True))]
    assert max(map(len, lines)) <= width
    text = "\n".join(lines)
    assert "PROBABLY ONE PERSON" in text and "NOT ENOUGH TO SAY" in text and "Jane Roe" in text
    if width >= 54:
        assert len(lines) <= 32
    menu = screen.Menu(v, io.StringIO(), screen.Pen("none"))
    for key in ("1", "?", "p", "f", "n", "l"):
        assert max(map(len, menu.page(key, width))) <= width, key


def test_every_state_is_a_word_without_colour():
    plain = screen.result(a_view(), 80, screen.Pen("none"))
    assert not any("\x1b" in x for x in plain)
    assert [CODES.sub("", x) for x in screen.result(a_view(), 80, screen.Pen("normal"))] == plain


def test_text_from_a_site_cannot_drive_the_terminal():
    bad = account("Evil\x1b[2J", name="Jane\x1b]0;owned\x07 Roe", code="d" * 32)
    found = [bad, account("Beta", code="d" * 32)]
    v = a_view(found=found, people=people.group(found, "jane"))
    for lines in (screen.result(v, 60, screen.Pen("none")), screen.spoken(v), screen.full_lists(v, 60, screen.Pen("none"))):
        assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f]", "\n".join(lines))
    assert screen.Pen("none", links=True).link("x", "https://a.example/\x1b\\bad") == "x"


def test_the_spoken_view_is_whole_sentences():
    lines = screen.spoken(a_view())
    assert all(x.endswith(".") for x in lines) and "Group 1 of 1: probably one person, 2 accounts." in lines
    assert not any("  " in x for x in lines)


def test_no_answer_is_never_shown_as_no_account():
    v = a_view(found=[], people=None, summary={"attempted": 900, "answered": 0, "unanswered": 900})
    text = "\n".join(screen.result(v, 80, screen.Pen("none")))
    assert "Nothing was checked" in text and "No account" not in text


def run_menu(keys, v=None, **kw):
    out, answers = io.StringIO(), iter(keys)

    def read(prompt):
        out.write(prompt)
        try:
            return next(answers)
        except StopIteration:
            raise EOFError from None
    screen.Menu(v or a_view(), out, screen.Pen("none"), read=read, height=30, **kw).run()
    return out.getvalue()


def test_the_menu_opens_what_is_asked_and_always_ends():
    text = run_menu(["1", "zzz", "9", "?", "", "q"])
    assert "same picture code as Beta" in text and "Nothing under 'zzz'" in text and "Nothing under '9'" in text
    assert "more lines" in text                                 # long lists come a page at a time
    run_menu([])                                                # end of input ends it
    opened = []
    assert "Opened the graph" in run_menu(["g"], open_file=lambda p: opened.append(p) or True) and opened
    assert "No browser could be opened" in run_menu(["g"], open_file=lambda p: False)


def test_settings_are_remembered_and_a_broken_file_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setenv("HELIX_SETTINGS", str(tmp_path / "deep" / "settings.json"))
    assert screen.load_settings() == {} and screen.save_setting("theme", "contrast")
    assert screen.load_settings() == {"theme": "contrast"}

    class Tty(io.StringIO):
        def isatty(self):
            return True
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert screen.pick_theme(Tty()) == "contrast" and screen.pick_theme(io.StringIO()) == "none"
    monkeypatch.setenv("NO_COLOR", "1")
    assert screen.pick_theme(Tty()) == "none" and screen.pick_theme(Tty(), "normal") == "normal"
    (tmp_path / "deep" / "settings.json").write_text("{oops")
    assert screen.load_settings() == {}


def test_the_backstage_keeps_steps_warnings_and_last_words():
    steps = []
    b = screen.Backstage(steps.append)
    print("\n  \x1b[96m[*]\x1b[0m Loading lists...\n  plain\n  \x1b[91m[!]\x1b[0m The proxy refused\n  try again", file=b)
    assert steps == ["Loading lists..."] and b.notes == ["The proxy refused"]
    assert b.last_words() == ["  [!] The proxy refused", "  try again"] and "plain" in b.log()


# Plain names, several names

def test_plain_names_and_addresses_are_told_apart():
    class A:
        target = ["@jane", "jane@example.com", "jane"]
        username = email = None
    assert cli._targets(A) == (["jane"], ["jane@example.com"])


def test_a_username_is_only_guessed_when_the_address_suggests_one():
    row = {"directory": "GitHub accounts", "written_by": "owner", "status": "found",
           "found": [{"platform": "GitHub", "url": "https://github.com/jroe99", "says": {"username": "jroe99"}}]}
    assert cli.username_for([row], {}, "x@example.com", set())[0] == "jroe99"
    assert cli.username_for([], {}, "john@example.com", set()) == ("", "")
    name, why = cli.username_for([], {}, "kennethsweezy@example.com", set())
    assert name == "kennethsweezy" and "guess" in why
    assert cli.username_for([], {"throwaway": True}, "kennethsweezy@example.com", set()) == ("", "")


def report(username, *accounts):
    return {"username": username, "accounts": list(accounts), "summary": {"answered": 5}, "people": {}}


def test_two_names_are_compared_by_what_their_accounts_say():
    a = report("jane_roe", account("Alpha", code="c" * 32), account("Beta"))
    b = report("jroe99", account("Gamma", code="c" * 32))
    c = many.cross(a, b)
    assert c["verdict"] == people.PROBABLY and c["ties"][0]["agrees"] == ["same picture code"]
    assert many.cross(a, report("jroe99", account("Delta")))["verdict"] == "nothing ties them"


@pytest.mark.asyncio
async def test_a_batch_goes_on_after_a_bad_or_left_out_name(tmp_path, monkeypatch):
    async def scan(name, platforms=None, purpose=""):
        if name == "gone":
            raise many.api.LeftOut("left out")
        return report(name, account("=HYPERLINK(1)"))
    listed = tmp_path / "names.txt"
    listed.write_text("\ufeffjane\n# a note\n\n@gone\nbad name!\njane\n", encoding="utf-8")
    names = many.read_names(str(listed))
    assert names == ["jane", "gone", "bad name!"]
    rows = await many.batch(names, {}, scan=scan)
    assert rows[0]["accounts"] == 1 and "left-out" in rows[1]["status"] and rows[2]["status"] != "ok"
    files = many.save_batch(rows, str(tmp_path / "out"))
    assert len(json.load(open(files["json"]))["names"]) == 3
    assert "'=HYPERLINK(1)" in open(files["csv"], encoding="utf-8").read()       # never run as a formula


def test_likely_spellings_are_valid_distinct_and_ranked():
    v = many.ranked_variants("jane_roe", 6)
    assert v[:3] == ["janeroe", "jane.roe", "jane-roe"] and len(set(v)) == 6 and "jane_roe" not in v
