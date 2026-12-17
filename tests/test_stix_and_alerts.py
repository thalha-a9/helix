"""
STIX 2.1 export and watch alerts.

The bundle is parsed by the stix2 library (when installed), holds only
confirmed accounts, and counts the unanswered sites. Alerts post the changes
to a webhook in Discord, Slack or plain JSON form, only when something new,
removed or changed, and a failed post never fails the scan.
"""

import json

import pytest
from aiohttp import web

from helix_osint import notify, stix

RESULTS = [
    {"platform": "GitHub", "url": "https://github.com/janeroe", "found": True,
     "identity_confidence": "MEDIUM", "evidence": ["same picture as GitLab"], "og_title": "Jane Roe"},
    {"platform": "Git Lab", "url": "https://gitlab.com/janeroe", "found": True},
    {"platform": "Short", "url": "https://short.example/janeroe", "found": False, "unconfirmed": True,
     "error": "unconfirmed: a same-length made-up name was also found"},
    {"platform": "Wall", "url": "https://wall.example/janeroe", "found": False, "error": "timeout"},
    {"platform": "Empty", "url": "https://empty.example/janeroe", "found": False, "error": None},
]


def test_the_bundle_holds_confirmed_accounts_and_counts_the_rest():
    b = stix.bundle("janeroe", "username", RESULTS, "2026-12-05T10:00:00+00:00",
                    "2026-12-05T10:05:00+00:00", "my own accounts")
    kinds = [o["type"] for o in b["objects"]]
    assert kinds.count("user-account") == 2 and kinds.count("url") == 2
    accs = {o["account_type"]: o for o in b["objects"] if o["type"] == "user-account"}
    assert set(accs) == {"github", "git-lab"}
    assert accs["github"]["account_login"] == "janeroe"
    assert accs["github"]["display_name"] == "Jane Roe"
    assert accs["github"]["x_helix_identity_confidence"] == "MEDIUM"
    assert accs["git-lab"]["x_helix_identity_confidence"] == "LOW"
    obs = next(o for o in b["objects"] if o["type"] == "observed-data")
    assert obs["x_helix_unanswered"] == 2 and obs["x_helix_unconfirmed"] == 1   # Helix counts an unconfirmed hit as no clear answer
    assert obs["first_observed"] == "2026-12-05T10:00:00.000Z"
    assert set(obs["object_refs"]) == {o["id"] for o in b["objects"] if o["type"] in ("user-account", "url")}
    # the same account always gets the same id
    again = stix.bundle("janeroe", "username", RESULTS)
    assert {o["id"] for o in again["objects"] if o["type"] == "user-account"} == \
        {o["id"] for o in accs.values()}


def test_the_bundle_is_valid_stix_2_1():
    stix2 = pytest.importorskip("stix2")
    b = stix.bundle("janeroe", "username", RESULTS)
    parsed = stix2.parse(json.dumps(b), allow_custom=True)
    assert len(parsed.objects) == len(b["objects"])
    e = stix.bundle("jane@example.org", "email", [RESULTS[0]])
    stix2.parse(json.dumps(e), allow_custom=True)
    assert any(o["type"] == "email-addr" for o in e["objects"])


def test_nothing_found_gives_no_observed_data():
    b = stix.bundle("janeroe", "username", RESULTS[2:])
    assert [o["type"] for o in b["objects"]] == ["identity"]


CHANGES = {"new": [{"platform": "Mastodon", "url": "https://m.example/@janeroe"}],
           "removed": [], "changed": [{"platform": "GitHub", "url": "https://github.com/janeroe",
                                       "changes": ["bio changed"]}],
           "first_seen": [{"platform": "X", "url": "https://x.example/janeroe",
                           "why": "the site gave no clear answer last time"}],
           "not_checked": []}


@pytest.mark.parametrize("url,kind", [
    ("https://discord.com/api/webhooks/1/abc", "discord"),
    ("https://hooks.slack.com/services/T/B/x", "slack"),
    ("https://example.org/hook", "json"),
    ("https://discord.com/not-a-webhook", "json"),
])
def test_the_webhook_kind_is_read_from_the_address(url, kind):
    assert notify.kind_of(url) == kind


def test_alerts_only_when_something_new_removed_or_changed():
    assert not notify.should_send(None)                              # first snapshot
    quiet = {k: [] for k in CHANGES}
    assert not notify.should_send(quiet)
    assert not notify.should_send(dict(quiet, first_seen=CHANGES["first_seen"]))
    assert notify.should_send(CHANGES)
    assert notify.should_send(quiet, always=True)


def test_the_message_reads_plainly():
    t = notify.text("janeroe", CHANGES, "a" * 64, "2026-12-01T00:00:00+00:00")
    assert t.splitlines()[0] == "Helix watch: @janeroe, compared with 2026-12-01T00:00:00+00:00"
    assert "New: Mastodon https://m.example/@janeroe" in t
    assert "Changed: GitHub https://github.com/janeroe (bio changed)" in t
    for bad in ("—", "–", "→", "->"):
        assert bad not in t
    d = notify.payload("https://discord.com/api/webhooks/1/x", "janeroe", CHANGES, "a" * 64, "t")
    assert set(d) == {"content", "username", "allowed_mentions"} and d["allowed_mentions"] == {"parse": []}
    j = notify.payload("https://example.org/h", "janeroe", CHANGES, "a" * 64, "t", purpose="p")
    assert j["schema"] == "helix.watch.alert.v1" and j["counts"]["new"] == 1 and j["purpose"] == "p"


@pytest.mark.asyncio
async def test_an_alert_is_posted_and_a_dead_webhook_does_not_raise():
    got = []

    async def hook(request):
        got.append((request.headers.get("User-Agent"), await request.json()))
        return web.Response(status=204)
    app = web.Application()
    app.router.add_post("/hook", hook)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    url = f"http://127.0.0.1:{port}/hook"
    try:
        assert await notify.send(url, notify.payload(url, "janeroe", CHANGES, "a" * 64, "t")) == ""
        ua, body = got[0]
        assert ua.startswith("Helix-OSINT/") and body["username"] == "janeroe"
        assert "HTTP 404" in await notify.send(f"http://127.0.0.1:{port}/nope", {"x": 1})
    finally:
        await runner.cleanup()
    assert "could not reach" in await notify.send(f"http://127.0.0.1:{port}/hook", {"x": 1}, timeout=2)


def test_notify_needs_a_web_address():
    with pytest.raises(ValueError):
        notify.check_url("discord-webhook")
    assert notify.check_url("https://example.org/h")


@pytest.mark.asyncio
async def test_watch_with_notify_alerts_on_the_second_scan_only(monkeypatch, tmp_path, capsys):
    from helix_osint import cli as helix, leftout
    from test_cli_intel import _args
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(leftout, "load", lambda: set())
    sent = []

    async def fake_send(url, data, timeout=15.0):
        sent.append((url, data))
        return ""
    monkeypatch.setattr(notify, "send", fake_send)
    found = {"on": False}

    async def fake_scan(username, **kw):
        return [{"platform": "Exampleweb", "url": "https://example.org/u/janeroe",
                 "found": found["on"], "category": "social", "color": "#fff", "error": None,
                 "status_code": 200 if found["on"] else 404, "source": "builtin"}]
    monkeypatch.setattr(helix, "check_username", fake_scan)
    hook = "https://hooks.slack.com/services/T/B/x"

    def args():
        return _args(tmp_path, email=None, breach=False, darkweb=False, report=False,
                     format="json", watch=True, notify=hook, notify_always=False)
    await helix.run(args())
    assert sent == [] and "No alert: first snapshot" in capsys.readouterr().out
    found["on"] = True
    report = await helix.run(args())
    assert len(sent) == 1 and sent[0][0] == hook
    assert "New: Exampleweb" in sent[0][1]["text"]
    assert "Alert sent to the slack webhook at hooks.slack.com" in capsys.readouterr().out
    assert report is not None


def test_a_known_creation_date_becomes_account_created():
    from helix_osint import stix
    r = {"platform": "GitHub", "url": "https://github.com/jane", "found": True,
         "identity_confidence": "LOW", "evidence": [], "account_made": "2013-04-05",
         "first_archived": "2014-01-01"}
    b = stix.bundle("jane", "username", [r], "2026-12-17T00:00:00Z", "2026-12-17T00:01:00Z")
    acc = next(o for o in b["objects"] if o["type"] == "user-account")
    assert acc["account_created"] == "2013-04-05T00:00:00Z"
    assert acc["x_helix_first_archived"] == "2014-01-01"
    try:
        import stix2
    except ImportError:
        return
    stix2.parse(b, allow_custom=True)
