"""Regressions from a full-database (~6,000 site) scan on a real network."""

import asyncio
import http.server
import socket
import threading
import time

import aiohttp
import pytest

from helix_osint import checker, netconfig
from helix_osint.platforms import PLATFORMS


# DNS: never the aiodns resolver

@pytest.mark.asyncio
async def test_connector_uses_system_resolver_with_dns_cache():
    """aiodns (pulled in by maigret) timed out under thousands of lookups."""
    connector = netconfig.build_connector(limit=5)
    try:
        assert isinstance(connector._resolver, aiohttp.ThreadedResolver)
        assert connector._use_dns_cache and connector._cached_hosts._ttl == 300
    finally:
        await connector.close()


# Fast mode for large scans

class SlowHandler(http.server.BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        SlowHandler.hits += 1
        time.sleep(1.0)
        try:
            self.send_response(200)
            self.end_headers()
        except OSError:
            pass

    def log_message(self, *args):
        pass


@pytest.fixture
def slow_server():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), SlowHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    SlowHandler.hits = 0
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()
    httpd.server_close()


def _plat(base):
    return {"url": f"{base}/{{username}}", "method": "status_code", "found": [200],
            "category": "other", "color": "#fff"}


@pytest.mark.asyncio
async def test_fast_mode_makes_a_single_attempt(slow_server, monkeypatch):
    monkeypatch.setattr(checker, "FAST_TIMEOUT", aiohttp.ClientTimeout(total=0.3))
    async with netconfig.new_session() as s:
        r = await checker.check_platform(s, "Slow", _plat(slow_server), "janeroe",
                                         asyncio.Semaphore(1), fast=True)
    assert r["error"] == "timeout"
    assert SlowHandler.hits == 1


@pytest.mark.asyncio
async def test_normal_mode_still_retries(slow_server, monkeypatch):
    monkeypatch.setattr(checker, "TIMEOUT", aiohttp.ClientTimeout(total=0.3))
    monkeypatch.setattr(checker.asyncio, "sleep", _no_sleep)
    async with netconfig.new_session() as s:
        r = await checker.check_platform(s, "Slow", _plat(slow_server), "janeroe",
                                         asyncio.Semaphore(1))
    assert r["error"] == "timeout"
    assert SlowHandler.hits == checker.MAX_RETRIES + 1


_real_sleep = asyncio.sleep


async def _no_sleep(delay, *a, **kw):
    await _real_sleep(0)


@pytest.mark.asyncio
async def test_large_platform_maps_scan_in_fast_mode(monkeypatch):
    seen = []

    async def fake_check(session, name, plat, username, sem, fast=False):
        seen.append(fast)
        return {"platform": name, "found": False}

    monkeypatch.setattr(checker, "check_platform", fake_check)
    big = {f"S{i}": {} for i in range(checker.FAST_SCAN_THRESHOLD + 1)}
    small = {f"S{i}": {} for i in range(10)}

    await checker.check_username("janeroe", platforms=big, control=False)
    assert set(seen) == {True}
    seen.clear()
    await checker.check_username("janeroe", platforms=small, control=False)
    assert set(seen) == {False}


# Steam: positive evidence only


def _steam_result():
    return {"platform": "Steam", "url": "https://steamcommunity.com/id/x",
            "category": "gaming", "color": "#fff", "found": False, "error": None,
            "confidence": "low", "bio_links": {}, "og_title": ""}


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    "<html><title>Steam Community :: Error</title>Too many requests</html>",
    "<html><title>Steam Community</title>Sorry! An error was encountered.</html>",
    "<html>Le profil spécifié est introuvable.</html>",
])
async def test_steam_pages_without_profile_data_are_not_found(body):
    r = _steam_result()
    await checker._apply(r, PLATFORMS["Steam"], "x", 200, body,
                         "https://steamcommunity.com/id/x", "https://steamcommunity.com/id/x")
    assert r["found"] is False


@pytest.mark.asyncio
async def test_steam_profile_page_is_found():
    body = ('<html><script>g_rgProfileData = {"url":"https:\\/\\/steamcommunity.com\\/id\\/x\\/",'
            '"steamid":"76561197960287930","personaname":"x"};</script></html>')
    r = _steam_result()
    await checker._apply(r, PLATFORMS["Steam"], "x", 200, body,
                         "https://steamcommunity.com/id/x", "https://steamcommunity.com/id/x")
    assert r["found"] is True


# Terminal noise

def test_network_noise_is_swallowed_but_real_errors_are_not():
    from helix_osint import cli as helix
    calls = []

    class Loop:
        def default_exception_handler(self, ctx):
            calls.append(ctx)

    loop = Loop()
    helix._quiet_network_noise(loop, {"exception": OSError(None, "Timeout while contacting DNS servers")})
    helix._quiet_network_noise(loop, {"exception": asyncio.TimeoutError()})
    assert calls == []

    helix._quiet_network_noise(loop, {"exception": ValueError("real bug")})
    helix._quiet_network_noise(loop, {"message": "no exception attached"})
    assert len(calls) == 2


# Timeout retry pass

@pytest.mark.asyncio
async def test_fast_sweep_retries_timeouts_at_calm_concurrency(monkeypatch):
    calls = {}
    sems = []

    async def fake_check(session, name, plat, username, sem, fast=False):
        calls[name] = calls.get(name, 0) + 1
        sems.append(sem)
        # Even sites time out on the first attempt only (a busy link).
        if int(name[1:]) % 2 == 0 and calls[name] == 1:
            return {"platform": name, "found": False, "error": "timeout"}
        return {"platform": name, "found": False, "error": None}

    monkeypatch.setattr(checker, "check_platform", fake_check)
    retried = []
    big = {f"S{i}": {} for i in range(checker.FAST_SCAN_THRESHOLD + 2)}
    res = await checker.check_username("janeroe", platforms=big, control=False,
                                       concurrency=400, retry_cb=retried.append)

    n_even = sum(1 for i in range(len(big)) if i % 2 == 0)
    assert retried == [n_even]
    assert all(r["error"] is None for r in res)
    assert sum(1 for r in res if r.get("retried")) == n_even
    assert calls["S0"] == 2 and calls["S1"] == 1
    # The retry pass runs at the calm limit, not the sweep's 400.
    assert sems[-1]._value <= checker.CALM_CONCURRENCY


@pytest.mark.asyncio
async def test_small_scans_have_no_retry_pass(monkeypatch):
    calls = []

    async def fake_check(session, name, plat, username, sem, fast=False):
        calls.append(name)
        return {"platform": name, "found": False, "error": "timeout"}

    monkeypatch.setattr(checker, "check_platform", fake_check)
    await checker.check_username("janeroe", platforms={"A": {}, "B": {}}, control=False)
    assert sorted(calls) == ["A", "B"]      # normal mode already retries inside check_platform


@pytest.mark.asyncio
async def test_a_site_that_times_out_twice_stays_a_timeout(monkeypatch):
    async def fake_check(session, name, plat, username, sem, fast=False):
        return {"platform": name, "found": False, "error": "timeout"}

    monkeypatch.setattr(checker, "check_platform", fake_check)
    big = {f"S{i}": {} for i in range(checker.FAST_SCAN_THRESHOLD + 1)}
    res = await checker.check_username("janeroe", platforms=big, control=False,
                                       retry_timeouts=True)
    assert all(r["error"] == "timeout" and r["retried"] for r in res)


@pytest.mark.parametrize("timed_out,total,limit,forced,expected", [
    (0,    8453, 250, None,  False),   # nothing to retry
    (231,  8453, 60,  None,  False),   # calm sweep, 2.7 % timeouts: mostly dead hosts
    (1508, 8453, 60,  None,  True),    # 18 % timed out at the calm limit: overloaded link
    (50,   8453, 250, None,  True),    # sweep ran hotter than the retry would
    (231,  8453, 60,  True,  True),    # --record-attempt: completeness first
    (1508, 8453, 250, False, False),   # explicitly off
])
def test_when_timeouts_are_retried(timed_out, total, limit, forced, expected):
    assert checker.should_retry_timeouts(timed_out, total, limit, forced) is expected


@pytest.mark.asyncio
async def test_calm_sweeps_with_few_timeouts_skip_the_retry(monkeypatch):
    calls = []

    async def fake_check(session, name, plat, username, sem, fast=False):
        calls.append(name)
        return {"platform": name, "found": False,
                "error": "timeout" if name == "S0" else None}

    monkeypatch.setattr(checker, "check_platform", fake_check)
    big = {f"S{i}": {} for i in range(checker.FAST_SCAN_THRESHOLD + 1)}
    retried = []
    await checker.check_username("janeroe", platforms=big, control=False, retry_cb=retried.append,
                                 concurrency=checker.CALM_CONCURRENCY)
    assert retried == [] and calls.count("S0") == 1
    # A scan that paces itself starts above the calm limit, so its timed-out
    # sites get the retry, as in any sweep that ran hotter than the retry.
    calls.clear()
    await checker.check_username("janeroe", platforms=big, control=False, retry_cb=retried.append)
    assert retried == [1] and calls.count("S0") == 2


@pytest.mark.asyncio
async def test_the_pace_drops_when_sites_time_out_and_rises_when_calm():
    limit = checker.AdaptiveLimit(start=150, low=60, high=250, window=10)
    for _ in range(10):
        limit.note(True)                       # all timed out
    assert limit.limit == 112
    for _ in range(10):
        limit.note(False)                      # calm again
    assert limit.limit == 122
    for _ in range(200):
        limit.note(True)
    assert limit.limit == 60                   # never below the floor
    for _ in range(400):
        limit.note(False)
    assert limit.limit == 250 and limit.peak == 250    # never above the ceiling
    assert limit.history[:3] == [150, 112, 122]
    limit.close()


@pytest.mark.asyncio
async def test_the_pace_limits_how_many_are_asked_at_once():
    limit = checker.AdaptiveLimit(start=4, low=2, high=4, window=5)
    in_flight, most = 0, 0

    async def one(timed_out):
        nonlocal in_flight, most
        async with limit:
            in_flight += 1
            most = max(most, in_flight)
            await asyncio.sleep(0.01)
            in_flight -= 1
        limit.note(timed_out)

    await asyncio.gather(*(one(False) for _ in range(20)))
    assert most == 4
    await asyncio.gather(*(one(True) for _ in range(5)))   # drops to 3
    most = 0
    await asyncio.gather(*(one(False) for _ in range(4)))
    assert limit.limit == 3 and most == 3
    limit.close()


@pytest.mark.asyncio
async def test_a_large_scan_reports_its_pace(monkeypatch):
    async def fake_check(session, name, plat, username, sem, fast=False):
        sem.note(False) if hasattr(sem, "note") else None
        return {"platform": name, "found": False, "error": None}

    monkeypatch.setattr(checker, "check_platform", fake_check)
    big = {f"S{i}": {} for i in range(checker.FAST_SCAN_THRESHOLD + 1)}
    pace = {}
    await checker.check_username("janeroe", platforms=big, control=False, pace=pace)
    assert pace["start"] == checker.ADAPTIVE_START and pace["low"] == checker.ADAPTIVE_LOW
    assert pace["end"] >= pace["start"]
    fixed = {}
    await checker.check_username("janeroe", platforms=big, control=False, pace=fixed, concurrency=90)
    assert fixed == {"start": 90, "low": 90, "high": 90, "peak": 90, "end": 90, "history": [90]}


@pytest.mark.asyncio
async def test_hits_are_checked_during_the_sweep_and_reported_only_when_confirmed(monkeypatch):
    sweep_done = asyncio.Event()
    checked_before_sweep_ended = []

    async def fake_check(session, name, plat, username, sem, fast=False):
        await asyncio.sleep(0.05 if name == "S9" else 0)
        if name == "S9":
            sweep_done.set()
        return {"platform": name, "found": name in ("S1", "S2"), "error": None}

    def fake_verifier(session, plat_map, sem, username, controls):
        async def verify(hit):
            checked_before_sweep_ended.append((hit["platform"], sweep_done.is_set()))
            return None if hit["platform"] == "S1" else checker.CONTROL_ERROR
        return verify

    monkeypatch.setattr(checker, "check_platform", fake_check)
    monkeypatch.setattr(checker, "_verifier", fake_verifier)
    events = []
    sites = {f"S{i}": {} for i in range(10)}
    results = await checker.check_username("janeroe", platforms=sites, event_cb=events.append,
                                           recover=False)
    # Both hits went to the control probe while the slow site was still out.
    assert sorted(checked_before_sweep_ended) == [("S1", False), ("S2", False)]
    kinds = [(e["type"], e.get("platform") or (e.get("result") or {}).get("platform") or e.get("phase"))
             for e in events]
    assert kinds[0] == ("phase", "sweep") and kinds[-1] == ("phase", "done")
    assert ("confirmed", "S1") in kinds and ("dropped", "S2") in kinds
    assert ("confirmed", "S2") not in kinds
    assert kinds.index(("hit", "S1")) < kinds.index(("confirmed", "S1"))
    found = {r["platform"] for r in results if r.get("found")}
    assert found == {"S1"}
