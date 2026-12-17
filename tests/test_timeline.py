"""The time line of found accounts (helix_osint.timeline)."""

import asyncio
import json

import pytest
from aiohttp import web

from helix_osint import timeline
from helix_osint.modules import wayback


def acc(platform, url, source="builtin", found=True):
    return {"platform": platform, "url": url, "source": source, "found": found, "category": "social"}


@pytest.mark.parametrize("url,handle", [
    ("https://github.com/jane", "jane"),
    ("https://lichess.org/@/jane", "jane"),
    ("https://mastodon.social/@jane", "jane"),
    ("https://lemmy.world/u/jane/", "jane"),
    ("https://news.ycombinator.com/user?id=jane", "jane"),
    ("https://bsky.app/profile/jane.bsky.social", "jane.bsky.social"),
])
def test_the_handle_comes_from_the_profile_address(url, handle):
    assert timeline.handle_of(url) == handle


def test_each_known_site_gets_its_own_public_api_and_others_none():
    assert timeline.lookup_for(acc("GitHub", "https://github.com/jane"))["api"] == \
        "https://api.github.com/users/jane"
    assert timeline.lookup_for(acc("X", "https://www.chess.com/member/jane"))["path"] == ["joined"]
    assert timeline.lookup_for(acc("X", "https://chess.com/member/jane"))["path"] == ["joined"]
    assert timeline.lookup_for(acc("m", "https://social.example/@jane", "fediverse"))["api"] == \
        "https://social.example/api/v1/accounts/lookup?acct=jane"
    assert timeline.lookup_for(acc("l", "https://lemmy.example/u/jane", "fediverse"))["api"] == \
        "https://lemmy.example/api/v3/user?username=jane"
    # A site Helix has no date rule for, and an address with no usable handle.
    assert timeline.lookup_for(acc("Steam", "https://steamcommunity.com/id/jane")) is None
    assert timeline.lookup_for(acc("GitHub", "https://github.com/")) is None
    # The @ form on a site that is not a fediverse server is not guessed at.
    assert timeline.lookup_for(acc("TikTok", "https://www.tiktok.com/@jane")) is None


@pytest.mark.parametrize("value,reader,want", [
    (1160418092, timeline.from_unix, "2006-10-09"),
    (1290415680000, timeline.from_unix, "2010-11-22"),          # milliseconds
    ("2014-05-27T21:11:00.023698Z", timeline.from_iso, "2014-05-27"),
    ("Dec 27, 2015", timeline.from_text, "2015-12-27"),
    (None, timeline.from_unix, None), ("soon", timeline.from_iso, None),
    ("2014-02-31T00:00:00Z", timeline.from_iso, None), (0, timeline.from_unix, None),
])
def test_dates_are_read_or_left_out_never_guessed(value, reader, want):
    assert reader(value) == want


def test_the_time_line_is_oldest_first_and_names_its_source():
    found = [acc("GitHub", "https://github.com/jane"), acc("Dev.to", "https://dev.to/jane"),
             acc("Steam", "https://steamcommunity.com/id/jane"),
             acc("Gone", "https://gone.example/jane", found=False)]
    made = {"GitHub": {"date": "2015-03-01", "source": "site API"},
            "Dev.to": {"error": "HTTP 404"}, "Gone": {"date": "2001-01-01"}}
    archived = {"GitHub": {"first_seen": "2016-01-01", "earliest_url": "https://web.archive.org/x"},
                "Dev.to": {"first_seen": "2014-06-01"}, "Steam": {"error": "not checked: timeout"}}
    t = timeline.build(found, made, archived)
    assert [(e["date"], e["platform"], e["event"]) for e in t["events"]] == [
        ("2014-06-01", "Dev.to", "first archived"),
        ("2015-03-01", "GitHub", "made"),
        ("2016-01-01", "GitHub", "first archived"),
    ]
    assert t["events"][2]["source"] == "Internet Archive" and t["events"][2]["capture"]
    assert t["undated"] == ["Steam"] and t["not_checked"] == ["Steam"]
    assert "not who held it" in t["note"]
    assert timeline.lines(t, limit=2)[-1] == "and 1 more in the report"


@pytest.fixture
async def apis():
    seen = []

    async def handle(request):
        seen.append(str(request.path))
        if request.path == "/users/jane":
            return web.json_response({"created_at": "2013-04-05T06:07:08Z"})
        return web.json_response({"message": "Not Found"}, status=404)

    app = web.Application()
    app.router.add_get("/{tail:.*}", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", seen
    await runner.cleanup()


@pytest.mark.asyncio
async def test_creation_dates_are_asked_only_for_confirmed_accounts(apis, monkeypatch):
    root, seen = apis
    base = root + "/users/{u}"
    monkeypatch.setitem(timeline.JOINED, "github.com",
                        {"api": base, "path": ["created_at"], "read": timeline.from_iso})
    found = [acc("GitHub", "https://github.com/jane"),
             acc("GitHub2", "https://github.com/nobody"),
             acc("GitHub3", "https://github.com/dropped", found=False)]
    made = await timeline.made_dates(found)
    assert made["GitHub"]["date"] == "2013-04-05"
    assert made["GitHub2"] == {"error": "HTTP 404"}
    assert "GitHub3" not in made
    assert sorted(seen) == ["/users/jane", "/users/nobody"]


@pytest.mark.asyncio
async def test_the_archive_lookup_keeps_only_the_first_capture(monkeypatch):
    calls = []

    async def fake_cdx(session, url):
        calls.append(url)
        if "fails" in url:
            return None, "timeout"
        if url.endswith("/jane"):
            return [("20180102030405", url), ("20200101000000", url)], ""
        return [], ""

    async def no_sleep(_):
        return None

    async def no_html(*_):
        raise AssertionError("the time line never fetches archived pages")

    monkeypatch.setattr(wayback, "_cdx", fake_cdx)
    monkeypatch.setattr(wayback, "_archived_html", no_html)
    monkeypatch.setattr(wayback.asyncio, "sleep", no_sleep)
    got = await wayback.first_archived([acc("A", "https://a.example/jane"),
                                        acc("B", "https://fails.example/jane"),
                                        acc("C", "https://c.example/never")])
    assert got["A"]["first_seen"] == "2018-01-02"
    assert got["B"] == {"url": "https://fails.example/jane", "error": "not checked: archive.org timeout"}
    assert "C" not in got


@pytest.mark.asyncio
async def test_run_uses_the_wayback_data_it_has_and_can_leave_the_archive_out(monkeypatch):
    async def no_dates(found, concurrency=6):
        return {}

    async def must_not_ask(found):
        raise AssertionError("the archive was asked")

    monkeypatch.setattr(timeline, "made_dates", no_dates)
    monkeypatch.setattr(wayback, "first_archived", must_not_ask)
    found = [acc("A", "https://a.example/jane")]
    t = await timeline.run(found, wayback_data={"A": {"first_seen": "2019-09-09"}})
    assert t["events"][0]["date"] == "2019-09-09"
    t = await timeline.run(found, archive=False)
    assert t["events"] == [] and t["undated"] == ["A"]
    json.dumps(t)


@pytest.mark.asyncio
async def test_an_unreachable_archive_is_asked_once_not_for_every_profile(monkeypatch):
    calls = []

    async def down(session, url):
        calls.append(url)
        return None, "Cannot connect to host web.archive.org:443 [Connection reset by peer]"

    async def no_sleep(_):
        return None

    monkeypatch.setattr(wayback, "_cdx", down)
    monkeypatch.setattr(wayback.asyncio, "sleep", no_sleep)
    found = [acc(f"S{i}", f"https://s{i}.example/jane") for i in range(10)]
    got = await wayback.first_archived(found)
    assert len(calls) <= 2                            # the two asked at once, then no more
    assert len(got) == 10 and all(v["error"].startswith("not checked: archive.org Cannot connect")
                                  for v in got.values())
