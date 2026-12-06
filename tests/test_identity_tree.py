"""
The identity tree: handles and email addresses declared on the profiles
found, arranged by who declared them, each account with its grade, and
left-out names and addresses never followed.
"""

import json
import os

import pytest

from helix_osint import cli as helix
from helix_osint import leftout, pivot, tree

from test_cli_intel import _args          # noqa: E402


def acc(platform, grade="LOW", bio="", links=None):
    return {"platform": platform, "url": f"https://{platform.lower()}.example/x", "found": True,
            "identity_confidence": grade, "evidence": ["same username"],
            "declared_bio": bio, "bio_links": links or {}, "category": "dev", "color": "#fff",
            "source": "builtin", "error": None}


ROOT = [acc("GitHub", "MEDIUM", "mail me at Jane.Roe@Mail.example or noreply@github.com",
            {"twitter": "@janeroe_dev"}),
        acc("Dev.to", links={"github": "janeroe_dev"}),
        {"platform": "Wall", "found": False, "unconfirmed": True, "category": "other",
         "color": "#fff", "url": "https://wall.example/x", "error": None}]
PIVOT = {"janeroe_dev": {"depth": 1, "discovered_via": "GitHub",
                         "results": [acc("GitLab", "HIGH", links={"site": "jr_art"})],
                         "found": [acc("GitLab", "HIGH", links={"site": "jr_art"})]},
         "jr_art": {"depth": 2, "discovered_via": "GitLab", "results": [], "found": []}}


def test_emails_in_a_bio_are_read_and_placeholders_skipped():
    assert tree.emails_in(ROOT[0]) == {"jane.roe@mail.example"}
    assert tree.emails_in(acc("X", bio="write to user@example.com")) == set()


def test_the_tree_puts_each_handle_under_who_declared_it():
    t = tree.build("JaneRoe", ROOT, PIVOT, {"jane.roe@mail.example": [
        {"platform": "Gravatar", "url": "https://gravatar.com/h", "found": True,
         "identity_confidence": "LOW"}]})
    assert t["schema"] == "helix.tree.v1" and t["root"] == "janeroe"
    assert t["handles"] == 2 and t["emails"] == 1
    root = t["tree"]
    assert [a["platform"] for a in root["accounts"]] == ["GitHub", "Dev.to"]
    assert root["unconfirmed"] == 1
    dev = root["children"][0]
    assert dev["handle"] == "janeroe_dev" and dev["depth"] == 1
    assert dev["tie"] == "declared by 2 profiles"            # GitHub and Dev.to both said so
    assert dev["accounts"][0]["identity_confidence"] == "HIGH"
    art = dev["children"][0]
    assert art["handle"] == "jr_art" and art["tie"] == "declared by 1 profile (a lead)"
    mail = root["emails"][0]
    assert mail["email"] == "jane.roe@mail.example" and mail["checked"]
    assert mail["accounts"][0]["platform"] == "Gravatar"
    assert t["accounts"] == 2 + 1 + 1                          # root, GitLab, Gravatar
    json.dumps(t)


def test_the_tree_reads_as_plain_text():
    text = "\n".join(tree.lines(tree.build("janeroe", ROOT, PIVOT, {})))
    assert "@janeroe" in text and "@janeroe_dev  (declared by 2 profiles, via Dev.to, GitHub)" in text
    assert "email jane.roe@mail.example" in text and "not checked" in text
    for bad in ("—", "–", "→", "->"):
        assert bad not in text


def test_left_out_addresses_are_never_followed():
    tokens = {leftout.token("jane.roe@mail.example")}
    assert tree.to_follow(ROOT, set(), tokens) == []
    assert tree.to_follow(ROOT, set(), set()) == ["jane.roe@mail.example"]
    seen = {"jane.roe@mail.example"}
    assert tree.to_follow(ROOT, seen, set()) == []              # never twice


@pytest.mark.asyncio
async def test_pivoted_accounts_are_graded(monkeypatch):
    async def fake_check(username, **kw):
        return [{"platform": "GitLab", "url": "https://gitlab.example/" + username,
                 "found": True, "confidence": "high", "bio_links": {}}]
    import helix_osint.checker as ck
    monkeypatch.setattr(ck, "check_username", fake_check)
    monkeypatch.setattr(leftout, "load", lambda: set())
    out = await pivot.pivot_scan("janeroe", ROOT, {}, max_depth=1)
    assert set(out) == {"janeroe_dev"}
    assert out["janeroe_dev"]["found"][0]["identity_confidence"] in ("LOW", "MEDIUM", "HIGH")


@pytest.mark.asyncio
async def test_the_command_prints_and_saves_the_tree(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)

    async def fake_scan(username, **kw):
        return [dict(r) for r in ROOT]

    async def fake_pivot(*a, **k):
        return {k2: dict(v) for k2, v in PIVOT.items()}

    async def fake_email(address):
        assert address == "jane.roe@mail.example"
        return [{"platform": "Gravatar", "url": "https://gravatar.com/h", "found": True}]
    monkeypatch.setattr(helix, "check_username", fake_scan)
    monkeypatch.setattr(pivot, "pivot_scan", fake_pivot)
    monkeypatch.setattr(helix, "check_email", fake_email)
    monkeypatch.setattr(leftout, "load", lambda: set())
    report = await helix.run(_args(tmp_path, email=None, breach=False, darkweb=False,
                                   report=False, pivot=True, format="json"))
    out = capsys.readouterr().out
    assert "Identity tree" in out and "@janeroe_dev" in out
    path = os.path.join(tmp_path, "results", "janeroe", "janeroe_tree.json")
    saved = json.load(open(path))
    assert saved["handles"] == 2 and saved["emails"] == 1
    assert report["tree"]["root"] == "janeroe"
