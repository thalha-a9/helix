"""The email sources: what counts as an answer. Every address is made up."""
import hashlib
import json

import pytest

from helix_osint import email_intel, email_sources as src, health, people, screen

ME = "jane@janeroe.example"


def getter(answers):
    async def get(url, **k):
        for key, v in answers.items():
            if key in url:
                if isinstance(v, Exception):
                    raise v
                return v if isinstance(v, (str, type(None))) else json.dumps(v)
        return None
    return get


CASES = {     # source: (its answer when it knows the address, what must come out)
    "hexpm": ({"hex.pm": {"username": "jroe", "email": "JANE@janeroe.example", "packages": [1, 2]}}, "jroe, 2 packages"),
    "gerrit": ({"go-review": ")]}'\n" + json.dumps([{"owner": {"email": ME, "name": "Jane Roe", "username": "jr"}, "updated": "2026-01-02 x"}])},
               "jr, Jane Roe, last change 2026-01-02"),
    "bugzilla": ({"bugs.kde.org": {"bugs": [{"id": 7, "creation_time": "2020-05-05T", "creator_detail": {"email": ME, "real_name": "Jane"}}]}},
                 "Jane, filed bug 7 on 2020-05-05"),
    "archive_uploads": ({"advancedsearch": {"response": {"numFound": 3, "docs": [{"identifier": "it"}]}}, "metadata/uploader": {"result": ME},
                         "/details/it": '<a href="/details/@jane_r" class="item-upload-info__uploader-name">'}, "jane_r, 3 uploads"),
    "mailvelope": ({"mailvelope": "info:1:1\npub:" + "A" * 40 + ":1::\nuid:Jane%20Roe%20%3Cjane@janeroe.example%3E:1::\n"}, "Jane Roe"),
    "google_calendar": ({"calendar": "BEGIN:VCALENDAR\r\nX-WR-CALNAME:Jane\r\nX-WR-TIMEZONE:Asia/Kolkata\r\nBEGIN:VEVENT\r\nSUMMARY:secret\r\nEND:VCALENDAR\r\n"},
                        "Jane, time zone Asia/Kolkata, 1 entry"),
    "cpan": ({"metacpan": {"hits": {"hits": [{"_source": {"pauseid": "JROE", "email": [ME], "city": "Mysuru", "country": "IN"}}]}}}, "jroe, Mysuru, IN"),
    "r_packages": ({"r-universe": {"results": [{"maintainer": {"email": ME, "name": "Jane", "login": "jr"}}], "total": 1}}, "jr, Jane, 1 package"),
    "project_lists": ({"mail.python.org": {"results": [{"sender": {"address": "jane (a) janeroe.example"}, "sender_name": "Jane", "date": "2024-01-01T"}]}},
                      "Jane, wrote on 2024-01-01"),
    "apache_lists": ({"quick=true": {"hits": 4, "active_months": {"2020-01": 1, "2021-02": 3}}, "d=2021-02": {"participants": [
        {"name": "Jane", "gravatar": hashlib.md5(ME.encode()).hexdigest()}]}}, "Jane, 4 mails, 2020-01 to 2021-02"),
    "debian_bugs": ({"debian": 'Reported by: <a href="x">Jane Roe &lt;jane@janeroe.example&gt;</a>'}, "Jane Roe, 1 report"),
    "papers": ({"europepmc": {"resultList": {"result": [{"source": "MED", "id": "1", "title": "On maps.", "pubYear": "2021", "authorList": {"author": [
        {"firstName": "Jane", "lastName": "Roe", "affiliation": f"Mysuru. {ME}"}]}}]}}}, "Jane Roe, On maps (2021)"),
    "trials": ({"clinicaltrials": {"studies": [{"protocolSection": {"identificationModule": {"nctId": "N1", "briefTitle": "Sleep"},
                "contactsLocationsModule": {"locations": [{"contacts": [{"name": "Jane", "phone": "555", "email": ME}]}]}}}]}}, "Jane, contact for: Sleep"),
    "hacker_news": ({"algolia": {"hits": [{"author": "jr", "comment_text": f"mail {ME}."}]}}, "jr, 1 post with the address, most by this account"),
    "ietf": ({"email/?address": {"objects": [{"address": ME, "person": "/api/v1/person/person/5/"}]}, "person/person/5": {"name": "Jane"}}, "Jane"),
    "bluesky_domain": ({"bsky": {"handle": "janeroe.example", "displayName": "Jane"}}, "janeroe.example, Jane"),
}


def test_every_source_has_a_case_and_a_daily_test_address():
    assert {x[3].__name__ for x in src.SOURCES} == set(CASES)
    assert {d[0] for d in email_intel.DIRECTORIES} == set(src.PROOF)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(CASES))
async def test_a_source_counts_only_an_answer_that_shows_the_address(name):
    answers, line = CASES[name]
    fn = getattr(src, name)
    found = await fn(getter(answers), ME)
    assert [email_intel.said(f["says"]) for f in found] == [line]
    assert "secret" not in json.dumps(found) and "555" not in json.dumps(found)
    if name != "google_calendar":           # that one answers 404 instead
        other = "john@other.example"
        assert await fn(getter(answers), other) == []        # the same answer, for somebody else's address
    assert await fn(getter({}), ME) == []


@pytest.mark.asyncio
async def test_a_dead_server_is_not_a_no():
    with pytest.raises(src.Stop, match="bugs.kde.org"):
        await src.bugzilla(getter({"bugs.kde.org": src.Stop("HTTP 500")}), ME)
    found = await src.bugzilla(getter({"bugs.winehq.org": src.Stop("x"), **CASES["bugzilla"][0]}), ME)
    assert len(found) == 1


async def rows_for(monkeypatch, answers, email=ME, off=None):
    async def fake(session, url, *a, **k):
        return await getter(answers)(url)

    async def no(session, url):
        return False
    monkeypatch.setattr(email_intel, "_get", fake)
    monkeypatch.setattr(email_intel, "_picture", no)
    monkeypatch.setattr(health, "load_switched_off", lambda: {"directories": off or {}})
    return {r["directory"]: r for r in await email_intel.directories(email)}


@pytest.mark.asyncio
async def test_a_source_that_knows_a_made_up_address_is_dropped(monkeypatch):
    rows = await rows_for(monkeypatch, {"ical": CASES["google_calendar"][0]["calendar"], **CASES["hexpm"][0]})
    assert rows["Google Calendar"]["status"] == "not checked: it says yes to a made-up address too"
    assert rows["Google Calendar"]["found"] == [] and rows["Hex.pm"]["status"] == "found"
    assert email_intel.owner_usernames(list(rows.values())) == ["jroe"]


@pytest.mark.asyncio
async def test_a_source_that_failed_the_daily_check_is_not_asked(monkeypatch):
    rows = await rows_for(monkeypatch, CASES["hexpm"][0], off={"Hex.pm": "says yes to a made-up address"})
    assert rows["Hex.pm"]["status"].startswith("not checked: left out") and not rows["Hex.pm"]["found"]


@pytest.mark.asyncio
async def test_a_confirmed_key_leads_to_keybase(monkeypatch):
    them = {"them": [{"basics": {"username": "jroe"}, "profile": {"full_name": "Jane"},
                      "proofs_summary": {"all": [{"service_url": "https://github.com/jroe"}]}}]}
    rows = await rows_for(monkeypatch, {**CASES["mailvelope"][0], "keybase": them})
    assert rows["Keybase"]["found"][0]["says"]["links"] == ["https://github.com/jroe"]
    assert "Keybase" not in await rows_for(monkeypatch, {"keyserver.ubuntu": CASES["mailvelope"][0]["mailvelope"], "keybase": them})


@pytest.mark.asyncio
async def test_an_address_a_site_gave_out_names_the_account(monkeypatch):
    mine = "42+old-name@users.noreply.github.com"
    rows = await rows_for(monkeypatch, {"api.github.com/user/42": {"login": "new-name", "id": 42}}, mine)
    assert email_intel.owner_usernames(list(rows.values()))[0] == "new-name"
    limited = await src.issued_account(getter({"github": src.Stop("rate limited")}), mine)
    assert limited[0]["says"] == {"username": "old-name"}
    gitlab = getter({"gitlab": [{"id": 9, "username": "jane"}]})
    assert (await src.issued_account(gitlab, "9-jane@users.noreply.gitlab.com"))[0]["says"]["username"] == "jane"
    assert await src.issued_account(gitlab, "8-jane@users.noreply.gitlab.com") == []      # somebody else has the name now
    assert src.issued("jane@example.com") == ()


@pytest.mark.asyncio
async def test_the_daily_test_names_a_source_that_is_fooled(monkeypatch):
    async def ask(session, name, email):
        if name == "IETF":
            raise src.Stop("rate limited")
        known = email == email_intel.normal(src.PROOF[name])
        return [1] if name == "CPAN" or (known and name != "Hex.pm") else []
    monkeypatch.setattr(email_intel, "_ask_one", ask)
    seen = await email_intel.check_directories()
    assert {n: seen[n]["state"] for n in ("CPAN", "Hex.pm", "IETF", "ORCID")} == {
        "CPAN": "broken", "Hex.pm": "unsure", "IETF": "blocked", "ORCID": "works"}
    state = health.update({**health.new_state(), "directories": seen}, {}, "2026-12-25T00:00:00+00:00")
    assert health.switched_off(state)["directories"] == {"CPAN": "says yes to a made-up address"}
    assert "says yes to a made-up address" in health.render_page(state)


def test_what_the_address_itself_says():
    e = email_intel
    assert e.relay("duck.com") == "DuckDuckGo" and e.relay("example.com") == ""
    assert e.registered_domain("mail.example.co.in") == "example.co.in" and e.registered_domain("a.example.org") == "example.org"
    line = e.facts_line({"domain": "x.gov.in", "kind": "a government address", "registered": "2001-01-01", "accepts_mail": True})
    assert line == "a government address at x.gov.in, a domain registered on 2001-01-01"
    assert "forwarding address from Firefox Relay" in e.facts_line({"domain": "mozmail.com", "relay": "Firefox Relay"})


def test_the_note_is_shown():
    row = {"directory": "CPAN", "sent": "the address", "written_by": "anyone", "status": "found",
           "found": [src.account("CPAN", "https://metacpan.org/author/J", note="4 packages")]}
    assert any("4 packages" in x for x in people.text_lines(None, [row]))
    page = screen.directory_page({"email": ME, "directories": [row]}, 60, screen.Pen("plain"))
    assert any("4 packages" in x for x in page)
