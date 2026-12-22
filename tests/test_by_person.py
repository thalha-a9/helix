"""Every output puts the people first and says why (Helix 7, part 7)."""

import csv
import json

import pytest

from helix_osint import dossier, email_intel, graph, i18n, mcp_server, people, report, stix, web
from helix_osint.pdf_report import _build_html

EVIL = '</script><script>alert(1)</script>'


def acc(site, /, **says):
    return {"platform": site, "url": f"https://{site.lower()}.example/jane", "found": True, "category": "dev", "color": "#fff",
            "source": "wmn", "confidence": "high", "identity_confidence": "MEDIUM", "evidence": ["same username"],
            "bio_links": {}, "profile": {**says, "compared": True}}


@pytest.fixture
def scan():
    found = [acc("Alpha", name="Jane Roe", code="c" * 32, bio=EVIL), acc("Beta", code="c" * 32), acc("Gamma", name="Pat Smith"),
             acc("Delta")]
    return found, people.group(found, "jane")


ROWS = [{"directory": "GitHub accounts", "sent": "x", "written_by": "owner", "status": "found",
         "found": [{"platform": "GitHub", "url": "https://github.com/jane", "says": {"username": "jane"}}]},
        {"directory": "PGP", "sent": "x", "written_by": "anyone", "status": "not checked: timeout", "found": []},
        {"directory": "Odd", "sent": "x", "written_by": "anyone", "status": "found",
         "found": [{"platform": "Odd", "url": "javascript:alert(1)", "says": {"name": EVIL}}]}]


def test_the_report_opens_with_the_people_and_escapes_what_sites_say(scan):
    found, who = scan
    html = _build_html("jane", found, who=who, directories=ROWS, email="jane@example.com", purpose="my own name")
    assert html.index("Who the accounts probably belong to") < html.index("Every account found")
    assert "Probably one person, 2 accounts" in html and "same picture code as Beta" in html and "my own name" in html
    assert "<script>" not in html and 'href="javascript' not in html
    assert "Its owner" in html and "not checked: timeout" in html
    assert "Not enough to say (1)" in html and "Say who they are, tied to nothing else (1)" in html


def test_text_csv_and_dossier_carry_the_person(scan, tmp_path):
    found, who = scan
    extra = {"people": who, "email": {"directories": ROWS}}
    text = open(report.save_txt("jane", found, str(tmp_path), extra), encoding="utf-8").read()
    assert text.index("WHO THE ACCOUNTS PROBABLY BELONG TO") < text.index("FOUND PROFILES") and "anyone can write this" in text
    rows = {r["platform"]: r for r in csv.DictReader(open(report.save_csv("jane", found, str(tmp_path), extra), encoding="utf-8"))}
    assert rows["Alpha"]["person"] == rows["Beta"]["person"] == "1" and rows["Delta"]["person"] == ""
    assert rows["Gamma"]["name"] == "Pat Smith"
    page = dossier._index("jane", "test", found, [], [], None, None, [], who, ROWS, "jane@example.com")
    assert "same picture code as Beta" in page and "<script>" not in page


def test_stix_has_one_grouping_per_person_that_refers_to_its_accounts(scan):
    found, who = scan
    objects = stix.bundle("jane", "username", found, who=who)["objects"]
    grouping = [o for o in objects if o["type"] == "grouping"]
    ids = {o["id"]: o for o in objects}
    assert len(grouping) == 1 and grouping[0]["x_helix_verdict"] == people.PROBABLY
    assert {ids[r]["x_helix_platform"] for r in grouping[0]["object_refs"]} == {"Alpha", "Beta"}


def test_the_graph_draws_each_person_and_why(scan, tmp_path):
    found, who = scan
    path = tmp_path / "g.html"
    graph.generate_graph("jane", found, str(path), who=who)
    html = path.read_text(encoding="utf-8")
    nodes = json.loads(html.split("const NODES=")[1].split(";\n")[0])
    links = json.loads(html.split("const LINKS=")[1].split(";\n")[0])
    crowd = json.loads(html.split("const PEOPLE=")[1].split(";\n")[0])
    by = {n["label"]: n for n in nodes}
    assert crowd == [{"n": 1, "label": "Jane Roe", "sure": people.PROBABLY}]
    assert by["Alpha"]["person"] == by["Beta"]["person"] == 1 and by["Delta"]["person"] == 0 and by["Gamma"]["alone"]
    tie = next(l for l in links if l["type"] == "tie")
    assert {tie["source"], tie["target"]} == {by["Alpha"]["id"], by["Beta"]["id"]} and tie["why"] == ["same picture code"]
    assert 'data-layout="people"' in html and "<script>alert" not in html


def test_other_programs_get_the_people(scan):
    found, who = scan
    b = mcp_server.brief({"target_type": "username", "username": "jane", "accounts": found, "summary": {}, "people": who})
    group = b["people"]["groups"][0]
    assert group["verdict"] == people.PROBABLY and {a["platform"] for a in group["accounts"]} == {"Alpha", "Beta"}
    assert b["people"]["not_enough_to_say"] == 1 and b["people"]["say_who_they_are"][0]["name"] == "Pat Smith"


@pytest.mark.asyncio
async def test_the_web_page_takes_an_address_or_a_name(scan):
    from aiohttp.test_utils import TestClient, TestServer
    asked = []

    async def one(name, **kw):
        asked.append((name, kw))
        return {"accounts": [], "results": [1]}

    async def mail(address, **kw):
        asked.append((address, kw))
        return {"accounts": [], "directories": ROWS}
    client = TestClient(TestServer(web.make_app("t", scan=one, scan_email=mail)))
    await client.start_server()
    try:
        head = {"Host": "127.0.0.1:1"}
        r = await client.get("/api/scan", params={"username": "jane@example.com", "token": "t", "purpose": "mine"}, headers=head)
        assert (await r.json())["directories"] and asked[0] == ("jane@example.com", {"purpose": "mine"})
        await client.get("/api/scan", params={"username": "@jane", "token": "t", "sources": "quick"}, headers=head)
        assert asked[1][0] == "jane" and asked[1][1]["quick"] is True and asked[1][1]["sources"] == "all"
    finally:
        await client.close()


def test_every_language_has_the_new_words():
    for lang in i18n.TEXT:
        for key in ("people", "sure", "maybe", "owner", "alone", "unknown", "public", "by_owner", "by_anyone", "copied", "quick"):
            assert i18n.TEXT[lang].get(key), (lang, key)
        assert "__T_" not in web.render(lang, "t")


def test_the_owner_of_the_address_is_a_group_even_alone():
    found = [acc("Alpha")]
    found[0]["email_tied"] = "shows the address you gave"
    who = people.group(found, "jane")
    assert people.verdict(people.real_groups(who)[0]) == "owns the address"
    assert email_intel.as_accounts(ROWS)[0]["platform"] == "GitHub"


def test_names_that_are_not_names():
    from helix_osint.profile import clean_name
    assert clean_name("Presentations by Jane Roe", "debian") == "Jane Roe"
    assert clean_name("Collections Jane Roe", "debian") == "Jane Roe" and clean_name("Support Zorn", "debian") == "Zorn"
    assert clean_name("O(2N)", "debian") == clean_name("Orléans, France", "debian") == ""
    for name in ("John Roe", "J4ne", "jane05roe", "王小明", "J. R. Roe", "Collections", "Anne-Marie O'Neil", "Roe, Jane"):
        assert clean_name(name, "debian") == name


def test_a_declared_handle_ties_only_the_account_that_has_it():
    a = acc("Dev.to")
    a["bio_links"] = {"twitter": "jane"}
    other = dict(acc("Twitter"), url="https://twitter.com/someoneelse")
    assert not people.real_groups(people.group([a, other], "jane"))
    mine = dict(acc("Twitter"), url="https://twitter.com/jane")
    assert people.real_groups(people.group([a, mine], "jane"))


def test_an_archived_page_is_the_account_it_is_a_copy_of():
    a = acc("Dev", name="Jane Roe", links=["https://x.com/jane"])
    copy = dict(acc("Twitter archived"), url="https://web.archive.org/web/2/https://twitter.com/jane")
    tweets = dict(acc("Tweets archived"), url="https://web.archive.org/web/*/https://twitter.com/jane/status/*")
    who = people.group([a, copy, tweets], "jane")
    assert who["same_page"] and [p["platform"] for p in people.real_groups(who)[0]["accounts"]] == ["Dev", "Twitter archived"]


def test_the_surest_group_comes_first_and_the_owner_of_the_address_before_it():
    found = [acc(s, name="Pat Smith") for s in ("A", "B", "C")]
    found += [acc(s, code="c" * 32) for s in ("D", "E")] + [dict(acc("F"), email_tied="shows the address you gave")]
    who = people.group(found, "qzwtorv")                       # an uncommon name: the same full name is a "may be"
    assert [sorted(a["platform"] for a in p["accounts"]) for p in who["people"]] == [["F"], ["D", "E"], ["A", "B", "C"]]


def test_a_picture_drawn_from_a_letter_ties_nobody():
    from helix_osint.phash import is_default_image
    drawn = "https://avatars.discourse-cdn.com/v4/letter/b/ebca7d/{size}.png"
    assert is_default_image(drawn) and is_default_image("https://stackblitz.com/avatars/B/62.svg")
    own = "https://cdn.example/avatars/b7/jane.png"
    assert not is_default_image(own)
    assert not people.real_groups(people.group([acc("A", avatar=drawn), acc("B", avatar=drawn)], "qzwtorv"))
    assert people.real_groups(people.group([acc("A", avatar=own), acc("B", avatar=own)], "qzwtorv"))
