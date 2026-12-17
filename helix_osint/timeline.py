"""
Helix: the time line of the accounts found.

Two kinds of dates, each with where it came from:

  made            when the account was made, from the site's own public
                  profile API, for the sites that publish it (JOINED below).
  first archived  the first capture of the profile in the Internet Archive,
                  for any site (helix_osint.modules.wayback).

Only accounts that passed the control probe are looked up, only on the site
that holds them and at the Internet Archive, never by contacting the person.
A site that gave no date is left out of the time line, never guessed.

A date says when an account or a capture began, not who held it then: a
username can change hands. The time line is a lead, like everything a
username match finds.
"""

import asyncio
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import quote, urlsplit

import aiohttp

from helix_osint import netconfig
from helix_osint.checker import USER_AGENT

SCHEMA = "helix.timeline.v1"
MADE = "made"
ARCHIVED = "first archived"
_TIMEOUT = aiohttp.ClientTimeout(total=15)
_HEADERS = {"User-Agent": USER_AGENT, "Accept": "application/json"}


# Reading a date

def from_unix(value) -> Optional[str]:
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if seconds > 1e11:                        # milliseconds
        seconds /= 1000
    if seconds <= 0:
        return None
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d")


def from_iso(value) -> Optional[str]:
    if not isinstance(value, str):
        return None
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", value)
    if not m:
        return None
    y, mo, d = (int(x) for x in m.groups())
    try:
        return datetime(y, mo, d).strftime("%Y-%m-%d")
    except ValueError:
        return None


def from_text(value) -> Optional[str]:
    """'Dec 27, 2015' (Dev.to)."""
    if not isinstance(value, str):
        return None
    for fmt in ("%b %d, %Y", "%B %d, %Y"):
        try:
            return datetime.strptime(value.strip(), fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _dig(data, path):
    for key in path:
        if isinstance(data, list):
            if not isinstance(key, int) or key >= len(data):
                return None
        elif not isinstance(data, dict):
            return None
        data = data[key] if isinstance(data, list) else data.get(key)
    return data


# Sites that publish when an account was made. Each entry: the profile host,
# the public API address ({u}: the handle from the profile address), where
# the date is in the answer, and how to read it. Checked by hand against a
# known account on 17 December 2026; GitHub and Reddit refuse data-centre
# addresses but answer from home connections.

JOINED: Dict[str, dict] = {
    "github.com":            {"api": "https://api.github.com/users/{u}", "path": ["created_at"],
                              "read": from_iso},
    "news.ycombinator.com":  {"api": "https://hacker-news.firebaseio.com/v0/user/{u}.json",
                              "path": ["created"], "read": from_unix},
    "www.chess.com":         {"api": "https://api.chess.com/pub/player/{u}", "path": ["joined"],
                              "read": from_unix},
    "lichess.org":           {"api": "https://lichess.org/api/user/{u}", "path": ["createdAt"],
                              "read": from_unix},
    "keybase.io":            {"api": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}"
                                     "&fields=basics",
                              "path": ["them", 0, "basics", "ctime"], "read": from_unix},
    "dev.to":                {"api": "https://dev.to/api/users/by_username?url={u}",
                              "path": ["joined_at"], "read": from_text},
    "hub.docker.com":        {"api": "https://hub.docker.com/v2/users/{u}/", "path": ["date_joined"],
                              "read": from_iso},
    "bsky.app":              {"api": "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
                                     "?actor={u}",
                              "path": ["createdAt"], "read": from_iso},
    "www.reddit.com":        {"api": "https://www.reddit.com/user/{u}/about.json",
                              "path": ["data", "created_utc"], "read": from_unix},
    "codeberg.org":          {"api": "https://codeberg.org/api/v1/users/{u}", "path": ["created"],
                              "read": from_iso},
    "gitea.com":             {"api": "https://gitea.com/api/v1/users/{u}", "path": ["created"],
                              "read": from_iso},
}
# The same sites under the addresses they are also listed at.
for _alias, _host in (("chess.com", "www.chess.com"), ("reddit.com", "www.reddit.com"),
                      ("old.reddit.com", "www.reddit.com"), ("www.github.com", "github.com"),
                      ("www.lichess.org", "lichess.org"), ("www.keybase.io", "keybase.io"),
                      ("www.dev.to", "dev.to")):
    JOINED[_alias] = JOINED[_host]

# Fediverse servers answer the same way whatever their name.
MASTODON_API = "https://{host}/api/v1/accounts/lookup?acct={u}"
LEMMY_API = "https://{host}/api/v3/user?username={u}"

_HANDLE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def handle_of(url: str) -> str:
    """The account's handle from its profile address: the last path part,
    without '@', 'u/', 'user/' or 'profile/' in front."""
    parts = urlsplit(url)
    m = re.search(r"(?:^|&)(?:id|user|username)=([^&]+)", parts.query)
    if m:                                     # news.ycombinator.com/user?id=jane
        return m.group(1)
    path = parts.path.rstrip("/")
    if not path:
        return ""
    return path.rsplit("/", 1)[-1].lstrip("@")


def lookup_for(r: dict) -> Optional[dict]:
    """{api, path, read} for one found account, or None when its site
    publishes no date Helix knows how to read."""
    url = str(r.get("url") or "")
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    handle = handle_of(url)
    if not host or not _HANDLE.match(handle or ""):
        return None
    rule = JOINED.get(host)
    if rule:
        return {**rule, "api": rule["api"].format(u=quote(handle, safe="._-"))}
    if r.get("source") == "fediverse":
        path = parts.path
        if "/@" in path:
            return {"api": MASTODON_API.format(host=host, u=quote(handle, safe="._-")),
                    "path": ["created_at"], "read": from_iso}
        if "/u/" in path:
            return {"api": LEMMY_API.format(host=host, u=quote(handle, safe="._-")),
                    "path": ["person_view", "person", "published"], "read": from_iso}
    return None


async def _get_json(session: aiohttp.ClientSession, url: str):
    try:
        async with session.get(url, timeout=_TIMEOUT, **netconfig.request_kwargs()) as resp:
            if resp.status != 200:
                return None, f"HTTP {resp.status}"
            return await resp.json(content_type=None), ""
    except asyncio.TimeoutError:
        return None, "timeout"
    except (aiohttp.ClientError, ValueError) as e:
        return None, netconfig.redact(str(e))[:120] or type(e).__name__


async def made_dates(found: List[dict], concurrency: int = 6) -> Dict[str, dict]:
    """{platform: {"date", "source": "site API", "api"}} for each found
    account whose site published its creation date; {platform: {"error"}}
    where it was asked and gave none."""
    todo = [(r, lookup_for(r)) for r in found if r.get("found")]
    todo = [(r, rule) for r, rule in todo if rule]
    out: Dict[str, dict] = {}
    if not todo:
        return out
    sem = asyncio.Semaphore(concurrency)
    connector = netconfig.build_connector(limit=concurrency, force_close=True)
    async with netconfig.new_session(connector=connector, headers=_HEADERS) as session:
        async def one(r, rule):
            async with sem:
                data, err = await _get_json(session, rule["api"])
            date = rule["read"](_dig(data, rule["path"])) if data is not None else None
            if date:
                out[r["platform"]] = {"date": date, "source": "site API", "api": rule["api"]}
            else:
                out[r["platform"]] = {"error": err or "no date in the answer"}
        await asyncio.gather(*(one(r, rule) for r, rule in todo))
    return out


def build(found: List[dict], made: Dict[str, dict], archived: Dict[str, dict]) -> dict:
    """The time line: every dated event, oldest first, and what could not be dated."""
    events = []
    by_platform = {r["platform"]: r for r in found if r.get("found")}
    for plat, m in made.items():
        if plat in by_platform and m.get("date"):
            events.append({"date": m["date"], "event": MADE, "platform": plat,
                           "url": by_platform[plat].get("url", ""), "source": m.get("source", "site API")})
    for plat, a in archived.items():
        if plat in by_platform and a.get("first_seen"):
            events.append({"date": a["first_seen"], "event": ARCHIVED, "platform": plat,
                           "url": by_platform[plat].get("url", ""), "source": "Internet Archive",
                           "capture": a.get("earliest_url", "")})
    events.sort(key=lambda e: (e["date"], e["event"] != MADE, e["platform"].lower()))
    dated = {e["platform"] for e in events}
    return {
        "schema": SCHEMA,
        "events": events,
        "undated": sorted(p for p in by_platform if p not in dated),
        "not_checked": sorted(p for p, a in {**archived, **made}.items() if a.get("error")
                              and p not in dated),
        "note": "A date says when an account or a capture began, not who held it then.",
    }


def lines(timeline: dict, limit: int = 15) -> List[str]:
    events = timeline.get("events") or []
    out = []
    for e in events[:limit]:
        out.append(f"{e['date']}  {e['platform']}: {e['event']} ({e['source']})")
    if len(events) > limit:
        out.append(f"and {len(events) - limit} more in the report")
    return out


async def run(found: List[dict], wayback_data: Optional[Dict[str, dict]] = None,
              archive: bool = True) -> dict:
    """Look up the dates for the confirmed accounts. wayback_data, when the
    scan already has it (--wayback), is used instead of asking the archive
    again; archive=False leaves the archive out."""
    confirmed = [r for r in found if r.get("found")]
    made_task = asyncio.ensure_future(made_dates(confirmed))
    if wayback_data is not None:
        archived = wayback_data
    elif archive:
        from helix_osint.modules.wayback import first_archived
        archived = await first_archived(confirmed)
    else:
        archived = {}
    made = await made_task
    return build(confirmed, made, archived)
