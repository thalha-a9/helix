"""Other projects' databases change without notice: Helix keeps working."""

import json
import os
import time

import pytest

from helix_osint import health
from helix_osint.adapters import entries, maigret_adapter, sherlock_adapter


def test_a_sherlock_entry_with_several_checks_is_read():
    """December 2026: errorType became a list for eight sites, and Helix lost all 577."""
    both = sherlock_adapter._translate({"url": "https://a.example/{}", "errorType": ["message", "status_code"],
                                        "errorMsg": "Page not found", "username_claimed": "blue"})
    assert both["method"] == "text_not_present" and both["not_found_text"] == "Page not found"
    assert both["known"] == "blue"
    two = sherlock_adapter._translate({"url": "https://a.example/{}", "errorType": ["status_code", "response_url"]})
    assert two["method"] == "status_code"
    assert sherlock_adapter._translate({"url": "https://a.example/{}", "errorType": ["new_kind"]}) is None


def test_one_unreadable_entry_costs_only_itself():
    def translate(e):
        return {"v": e["v"]} if e.get("keep", True) else None
    got, bad = entries.each_entry([("A", {"v": 1}), ("B", ["changed"]), ("C", {"keep": False}), ("D", {"v": 2})],
                                  translate)
    assert got == {"A": {"v": 1}, "D": {"v": 2}} and bad == 1


@pytest.mark.parametrize("adapter,fetch", [(sherlock_adapter, "fetch_sherlock_platforms"),
                                           (maigret_adapter, "fetch_maigret_platforms")])
@pytest.mark.asyncio
async def test_the_last_good_copy_is_used_when_today_cannot_be_read(adapter, fetch, monkeypatch, tmp_path, capsys):
    cache = tmp_path / "db.json"
    cache.write_text(json.dumps({"Old": {"url": "https://old.example/{username}"}}))
    week_ago = time.time() - 7 * 86400
    os.utime(cache, (week_ago, week_ago))
    monkeypatch.setattr(adapter, "_CACHE_FILE", cache)

    async def broken(timeout=30):
        raise RuntimeError("its format has changed")
    monkeypatch.setattr(adapter, fetch, broken)
    got = await adapter.load_with_fallback()
    assert list(got) == ["Old"] and "last good copy (1 platforms)" in capsys.readouterr().out
    cache.unlink()
    assert await adapter.load_with_fallback() == {}


def test_the_daily_check_refuses_a_database_that_suddenly_shrank():
    def site(src, **kw):
        return {"source": src, **kw}
    state = {"sites": {f"s{i}": site("sherlock") for i in range(100)} | {f"m{i}": site("maigret") for i in range(100)}}
    whole = {f"s{i}": site("sherlock") for i in range(90)} | {f"m{i}": site("maigret") for i in range(100)}
    assert health.missing_sources(state, whole) == []
    lost = {f"m{i}": site("maigret") for i in range(100)}
    assert health.missing_sources(state, lost) == ["sherlock: 0 sites, 100 in the record"]
    # Sites that moved to another database's rule still count for both.
    moved = {f"m{i}": site("maigret", alternates=[site("sherlock")]) for i in range(100)}
    assert health.missing_sources(state, moved) == []
