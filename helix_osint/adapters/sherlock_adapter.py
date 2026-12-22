"""
Helix: Sherlock Adapter  (with 24-hour local cache)
Cache: ~/.cache/helix/sherlock_data_v2.json: avoids re-downloading on every run.
"""
import aiohttp, json, re, time
from pathlib import Path
from typing import Dict, Optional
from helix_osint import netconfig
from helix_osint.adapters.entries import each_entry, stale_copy

# Multiple fallback URLs: Sherlock relocated data.json across releases
SHERLOCK_URLS = [
    # Current location (sherlock >= 0.16.0 - renamed to sherlock_project)
    "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json",
    # Previous location (sherlock 0.15.x)
    "https://raw.githubusercontent.com/sherlock-project/sherlock/main/sherlock/resources/data.json",
    # Legacy
    "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock/resources/data.json",
]
SHERLOCK_URL = SHERLOCK_URLS[0]  # kept for backward compat
_CACHE_DIR  = Path.home() / ".cache" / "helix"
# v2: entries carry Sherlock's isNSFW flag as "nsfw"; version-1 caches dropped
# it, so the 19 adult sites were scanned even without --nsfw.
_CACHE_FILE = _CACHE_DIR / "sherlock_data_v5.json"


def without_nsfw(platforms: Dict[str, dict], include_nsfw: bool) -> Dict[str, dict]:
    return platforms if include_nsfw else {k: v for k, v in platforms.items() if not v.get("nsfw")}
_CACHE_TTL  = 86_400   # 24 hours

_METHOD_MAP = {
    "status_code":  "status_code",
    "message":      "text_not_present",
    "response_url": "response_url",
}


def _load_cache() -> Optional[Dict]:
    try:
        if _CACHE_FILE.exists():
            age = time.time() - _CACHE_FILE.stat().st_mtime
            if age < _CACHE_TTL:
                return json.loads(_CACHE_FILE.read_text())
    except Exception:
        pass
    return None


def _save_cache(data: dict):
    try:
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _CACHE_FILE.write_text(json.dumps(data))
    except Exception:
        pass


def _method(error_type) -> Optional[str]:
    """Helix's rule for a site's errorType. Since December 2026 an entry may
    list several checks, all of which must say "found". Helix's text rule
    already asks for status 200 too, and its status rule for the user's name
    on the page, so the strictest one listed covers the rest."""
    kinds = error_type if isinstance(error_type, list) else [error_type]
    for kind in ("message", "status_code", "response_url"):
        if kind in kinds:
            return _METHOD_MAP[kind]
    return None


def _translate(info) -> Optional[dict]:
    """One Sherlock entry as a Helix definition, None when it cannot be used."""
    if not isinstance(info, dict):
        return None            # $schema and the like
    url_tmpl   = info.get("url", "")
    error_type = info.get("errorType", "status_code")
    if not url_tmpl or "{}" not in url_tmpl:
        return None
    method = _method(error_type)
    if not method:
        return None
    # A lookup that has to be POSTed cannot be made by a plain GET.
    if str(info.get("request_method") or "GET").upper() not in ("GET", "HEAD"):
        return None
    url  = url_tmpl.replace("{}", "{username}")
    pdef: dict = {
        "url": url, "method": method,
        "category": "sherlock", "color": "#a78bfa", "source": "sherlock",
    }
    # Where Sherlock asks another address than the profile page (an API),
    # ask that one and show the profile page.
    probe = info.get("urlProbe")
    if isinstance(probe, str) and "{}" in probe and probe.startswith("http"):
        pdef["check_url"] = probe.replace("{}", "{username}")
    if method == "status_code":
        pdef["found"] = [200]
    elif method == "text_not_present":
        # Every "not found" text counts, not only the first: Archive.org
        # lists three, Discord two.
        em = info.get("errorMsg", "")
        texts = [t for t in (em if isinstance(em, list) else [em]) if isinstance(t, str) and t]
        pdef["not_found_text"] = texts[0] if texts else ""
        if len(texts) > 1:
            pdef["not_found_texts"] = texts
    elif method == "response_url":
        pdef["error_url"] = info.get("errorUrl", "")
    headers = info.get("headers")
    if isinstance(headers, dict) and headers and all(
            isinstance(k, str) and isinstance(v, str) and not re.search(r"[\r\n]", k + v)
            for k, v in headers.items()):
        pdef["headers"] = dict(headers)
    if info.get("isNSFW"):
        pdef["nsfw"] = True
    # The account Sherlock lists as existing here, for the daily site check.
    claimed = info.get("username_claimed")
    if isinstance(claimed, str) and re.fullmatch(r"[A-Za-z0-9._\-]{1,50}", claimed):
        pdef["known"] = claimed
    return pdef


async def fetch_sherlock_platforms(timeout: int = 30) -> Dict[str, dict]:
    # Try cache first
    cached = _load_cache()
    if cached:
        return cached

    # Fetch from GitHub (try each URL in order)
    raw = None
    last_error = None
    async with netconfig.new_session() as session:
        for url in SHERLOCK_URLS:
            try:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=timeout),
                ) as resp:
                    if resp.status != 200:
                        last_error = f"HTTP {resp.status} from {url}"
                        continue
                    raw = await resp.json(content_type=None)
                    break  # success
            except Exception as e:
                last_error = f"{e} (trying {url})"
                continue
    if raw is None:
        raise RuntimeError(f"Sherlock fetch failed: all URLs tried. Last error: {last_error}")

    platforms, unreadable = each_entry(raw.items(), _translate)
    if unreadable:
        print(f"  [i] {unreadable} Sherlock entr{'y' if unreadable == 1 else 'ies'} could not be read and "
              f"{'was' if unreadable == 1 else 'were'} skipped")
    if not platforms:
        raise RuntimeError("no Sherlock entry could be read: its format has changed")

    _save_cache(platforms)
    return platforms


async def load_with_fallback(timeout: int = 30, include_nsfw: bool = False) -> Dict[str, dict]:
    cached = _load_cache()
    if cached:
        age = int(time.time() - _CACHE_FILE.stat().st_mtime)
        print(f"  [cache] Sherlock data loaded from cache ({age}s old)")
        return without_nsfw(cached, include_nsfw)
    try:
        p = await fetch_sherlock_platforms(timeout=timeout)
        _save_cache(p)
        print(f"  [cache] Sherlock data downloaded and cached ({len(p)} platforms)")
        return without_nsfw(p, include_nsfw)
    except Exception as e:
        print(f"\n  [!] Sherlock adapter warning: {e}")
        old = stale_copy(_CACHE_FILE)
        if old:
            print(f"  [i] Using the last good copy ({len(old)} platforms)\n")
            return without_nsfw(old, include_nsfw)
        print("  [!] Try --sherlock-timeout 60 or check your network connection\n")
        return {}
