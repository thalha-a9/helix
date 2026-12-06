"""
Helix: watch alerts (--watch --notify URL).

When a watched username has new, removed or changed accounts, Helix posts
what changed to a webhook. Discord and Slack webhook addresses get a message
in their own format; any other address gets one JSON object (schema
helix.watch.alert.v1). Nothing is sent for a first snapshot, or when nothing
changed, unless --notify-always is given. "First seen" and "not checked"
items are listed but never trigger an alert on their own: they may only mean
a site did not answer.

The request goes through the same proxy as the scan and names Helix in its
User-Agent. A failed post never fails the scan: it is reported and the
history is kept as usual.
"""

import json
from typing import Dict, List, Optional
from urllib.parse import urlparse

from helix_osint import __version__, netconfig

SCHEMA = "helix.watch.alert.v1"
TRIGGERS = ("new", "removed", "changed")
LABELS = (("new", "New"), ("removed", "Removed"), ("changed", "Changed"),
          ("first_seen", "First seen"), ("not_checked", "Not checked"))
MAX_ITEMS = 25


def kind_of(url: str) -> str:
    """'discord', 'slack' or 'json', by the webhook's address."""
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if host in ("discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com") \
            and p.path.startswith("/api/webhooks/"):
        return "discord"
    if host == "hooks.slack.com":
        return "slack"
    return "json"


def check_url(url: str) -> str:
    p = urlparse(url or "")
    if p.scheme not in ("https", "http") or not p.hostname:
        raise ValueError("--notify needs a web address (https://...)")
    return url


def should_send(changes: Optional[Dict], always: bool = False) -> bool:
    if changes is None:
        return False
    return always or any(changes.get(k) for k in TRIGGERS)


def text(username: str, changes: Dict, snapshot_hash: str, compared_with: str) -> str:
    """Plain text of the alert, short enough for a chat message."""
    lines = [f"Helix watch: @{username}, compared with {compared_with}"]
    shown = 0
    for key, label in LABELS:
        for item in changes.get(key, []):
            if shown >= MAX_ITEMS:
                break
            extra = "; ".join(item.get("changes", [])) or item.get("why", "")
            lines.append(f"{label}: {item['platform']} {item['url']}" + (f" ({extra})" if extra else ""))
            shown += 1
    total = sum(len(v) for v in changes.values())
    if total > shown:
        lines.append(f"and {total - shown} more in the history")
    if not total:
        lines.append("No change.")
    lines.append(f"Snapshot {snapshot_hash[:16]}")
    return "\n".join(lines)


def payload(url: str, username: str, changes: Dict, snapshot_hash: str, compared_with: str,
            purpose: str = "") -> Dict:
    body = text(username, changes, snapshot_hash, compared_with)
    kind = kind_of(url)
    if kind == "discord":
        return {"content": body[:1990], "username": "Helix",
                "allowed_mentions": {"parse": []}}
    if kind == "slack":
        return {"text": body}
    return {"schema": SCHEMA, "tool": {"name": "Helix", "version": __version__},
            "username": username, "purpose": purpose, "compared_with": compared_with,
            "snapshot_hash": snapshot_hash,
            "counts": {k: len(changes.get(k, [])) for k, _ in LABELS},
            "changes": changes, "text": body}


async def send(url: str, data: Dict, timeout: float = 15.0) -> str:
    """Post the alert. '' when it was accepted, else a short reason."""
    import aiohttp
    try:
        async with netconfig.new_session() as session:
            async with session.post(
                    url, data=json.dumps(data).encode(), timeout=aiohttp.ClientTimeout(total=timeout),
                    headers={"Content-Type": "application/json",
                             "User-Agent": f"Helix-OSINT/{__version__} (+https://github.com/thalha-a9/helix)"},
                    **netconfig.request_kwargs()) as r:
                if 200 <= r.status < 300:
                    return ""
                return f"the webhook answered HTTP {r.status}"
    except Exception as e:                      # never fails the scan
        return f"could not reach the webhook ({type(e).__name__})"


def summary(url: str) -> str:
    """Where alerts go, without the secret part of the address."""
    p = urlparse(url)
    return f"{kind_of(url)} webhook at {p.hostname}"


def items(changes: Dict) -> List[str]:
    return [k for k in TRIGGERS if changes.get(k)]
