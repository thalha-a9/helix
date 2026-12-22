"""
Helix: which of the accounts found are the same person.

Every pair of accounts is compared on what their profiles say. Points for
what agrees, points against for what contradicts:

  5  same picture code     both pictures come from the same Gravatar account,
                           so from the same email address
  5  same email address    both are tied to the address the analyst gave
  5  link to each other    each profile links to the other
  4  links to              one profile links to the other (its owner says so;
                           the other side has not confirmed it)
  4  same own site         both link to the same personal website
  3  same picture          the same image file, or a perceptual match (--phash)
  2  same full name        two words or more
  2  same bio              the same sentence
  1  same place
  1  same username         when it is uncommon or rare, never on its own

 -4  different full names
 -2  different countries

Two accounts are tied from 3 points up. Accounts are joined strongest tie
first, and a group never takes in an account whose full name or country
contradicts one already in it, unless they share a picture code or link to
each other. Everything else stays under "not enough to say", which for most
usernames is most accounts: strangers share names.

A group is "probably one person", never "is". A profile can be copied, and
anyone can link to anyone. No picture is ever read for a face.
"""

import re
from itertools import combinations
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from helix_osint import rarity
from helix_osint.profile import DRAWN_PICTURE

SCHEMA = "helix.people.v1"
TIE = 3
PROBABLY, MAYBE = "probably one person", "may be one person"
_PROOF = ("same picture code", "link to each other", "same email address")
# Hosts where many people have pages: a link there names an account, not a
# personal site.
_SHARED_HOSTS = {"x.com", "twitter.com", "github.com", "gitlab.com", "instagram.com", "facebook.com", "youtube.com",
                 "youtu.be", "linkedin.com", "t.me", "tiktok.com", "twitch.tv", "reddit.com", "medium.com",
                 "patreon.com", "ko-fi.com", "buymeacoffee.com", "paypal.me", "paypal.com", "discord.gg",
                 "discord.com", "linktr.ee", "google.com", "steamcommunity.com", "vk.com", "bsky.app",
                 "threads.net", "threads.com", "soundcloud.com", "spotify.com", "amazon.com", "apple.com",
                 "wikipedia.org", "gravatar.com", "archive.org", "bit.ly", "tinyurl.com", "amzn.to", "whatsapp.com",
                 "wa.me", "pinterest.com", "tumblr.com", "behance.net", "dribbble.com", "deviantart.com",
                 "stackoverflow.com", "mastodon.social", "opensea.io", "etsy.com", "gofundme.com", "gmail.com"}
_ALIASES = {"twitter.com": "x.com", "threads.net": "threads.com", "youtu.be": "youtube.com"}


def _live(url: str) -> str:
    """An archived page is the page it is a copy of."""
    return re.sub(r"(?i)^https?://web\.archive\.org/web/[^/]*/(?=https?://)", "", url or "")


def _host(url: str) -> str:
    url = _live(url)
    try:
        h = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    h = re.sub(r"^(?:www|m|mobile|old)\.", "", h)
    return _ALIASES.get(h, h)


def _address(url: str) -> str:
    """One spelling per address, so a link and a profile URL can be compared."""
    url = _live(url)
    host = _host(url)
    try:
        parts = urlsplit(url)
    except ValueError:                     # a broken address is no address
        return ""
    path = re.sub(r"/+$", "", parts.path).lower().replace("/@", "/")
    query = parts.query.lower() if re.search(r"(?:^|&)(?:id|u|user|username)=", parts.query) else ""
    return host + path + ("?" + query if query else "")


def _own_site(url: str) -> str:
    """The personal site a link points to, "" for a page on a shared host."""
    host = _host(url)
    base = ".".join(host.split(".")[-2:])
    if not host or base in _SHARED_HOSTS or host in _SHARED_HOSTS:
        return ""
    return host


def _words(name: str) -> List[str]:
    return [w for w in re.findall(r"[^\W\d_]+", (name or "").lower()) if len(w) > 1]


def _full(name: str, username: str) -> List[str]:
    """The words of a full name, [] for a nickname or a phrase."""
    words = _words(name)
    return words if 2 <= len(words) <= 4 else []


def same_full_name(a: str, b: str, username: str = "") -> Optional[bool]:
    """True: the same full name (any order). False: two full names with no
    word in common. None: nothing to conclude ("J. Roe" and "Jane Roe",
    a nickname)."""
    wa, wb = _full(a, username), _full(b, username)
    if not wa or not wb:
        return None
    if set(wa) == set(wb):
        return True
    shared = set(wa) & set(wb)
    if len(shared) >= 2:
        return True                    # a middle name on one side
    return None if shared else False


def _flat(text: str) -> str:
    return re.sub(r"[\W_]+", " ", (text or "").lower()).strip()


def compare(a: dict, b: dict, username: str, level: str, pictures: Dict[frozenset, bool],
            other_username: str = "") -> dict:
    """{"points", "agrees", "differs"} for two found accounts."""
    pa, pb = a.get("profile") or {}, b.get("profile") or {}
    agrees, differs, points = [], [], 0

    def yes(n, what):
        nonlocal points
        points += n
        agrees.append(what)

    if a.get("email_tied") and b.get("email_tied"):
        yes(5, "same email address")
    if pa.get("code") and pa.get("code") == pb.get("code"):
        yes(5, "same picture code")
    la, lb = {_address(x) for x in pa.get("links", [])}, {_address(x) for x in pb.get("links", [])}
    la.discard("")
    lb.discard("")
    ab, ba = _address(b.get("url", "")) in la, _address(a.get("url", "")) in lb
    declared = _declared(a, b, username), _declared(b, a, username)
    ab, ba = ab or declared[0], ba or declared[1]
    if ab and ba:
        yes(5, "link to each other")
    elif ab or ba:
        yes(4, f"{(a if ab else b)['platform']} links to {(b if ab else a)['platform']}")
    sites = {_own_site(x) for x in pa.get("links", [])} & {_own_site(x) for x in pb.get("links", [])} - {""}
    if sites:
        yes(4, f"same own site ({sorted(sites)[0]})")
    if "same picture code" not in agrees and (
            pictures.get(frozenset((a["platform"], b["platform"])))
            or (pa.get("avatar") and pa.get("avatar") == pb.get("avatar")
                and not DRAWN_PICTURE.search(pa["avatar"]))):
        yes(3, "same picture")
    named = same_full_name(pa.get("name", ""), pb.get("name", ""), username)
    if named:
        yes(2, f"same full name ({pa['name']})")
    elif named is False:
        points -= 4
        differs.append(f"different names ({pa['name']}; {pb['name']})")
    bio_a, bio_b = _flat(pa.get("bio")), _flat(pb.get("bio"))
    if bio_a and bio_a[:160] == bio_b[:160] and len(bio_a) >= 20:
        yes(2, "same bio")
    ca, cb = set(a.get("location_countries") or ()), set(b.get("location_countries") or ())
    if ca and cb and not ca & cb:
        points -= 2
        differs.append(f"different countries ({', '.join(sorted(ca))}; {', '.join(sorted(cb))})")
    elif pa.get("place") and _flat(pa["place"]) == _flat(pb.get("place")):
        yes(1, f"same place ({pa['place']})")
    elif ca & cb:
        yes(1, f"same country ({', '.join(sorted(ca & cb))})")
    if agrees and level != rarity.COMMON and not other_username:
        yes(1, f"same username, {level}")
    return {"points": points, "agrees": agrees, "differs": differs}


def _declared(a: dict, b: dict, username: str) -> bool:
    """a's own bio links (the built-in sites' patterns) name b's account: the
    site and the handle, which must be in b's address."""
    from helix_osint.confidence import _same_platform
    at = b.get("url", "").lower()
    return any(key != "website" and (handle or "").lower().strip("@") == username.lower() and username.lower() in at
               and _same_platform(key, b["platform"]) for key, handle in (a.get("bio_links") or {}).items())


def _fold(found: List[dict]) -> tuple:
    """Databases list some sites twice under two names. -> (the accounts with
    each page once, {other listing: the one kept})."""
    kept: Dict[str, dict] = {}
    twins: Dict[str, str] = {}
    out = []
    for r in found:
        key = _address(r.get("url", ""))
        first = kept.get(key) if key else None
        if first is None and key:              # /users/jane and /users/jane/portfolio
            first = next((k for a, k in kept.items() if a and (key.startswith(a + "/") or a.startswith(key + "/"))
                          and "/" in min(a, key, key=len)), None)
        if first is None:
            kept[key] = r
            out.append(r)
            continue
        twins[r["platform"]] = first["platform"]
        mine, other = first.get("profile") or {}, r.get("profile") or {}
        if other or mine:
            first["profile"] = {**other, **mine}
        first["email_tied"] = first.get("email_tied") or r.get("email_tied")
    return out, twins


def _one_site(a: dict, b: dict) -> bool:
    """Two entries for one site (diigo.com twice, habbo.it and habbo.de, or
    two viewers of the same Minecraft account)."""
    def brand(r):
        host = _host(r.get("url", "")).split(".")
        if len(host) > 2 and host[-2] in ("co", "com", "org", "net", "ac", "gov", "edu", "or", "ne"):
            return host[-3]                # shop.co.uk is "shop", not "co"
        return host[-2] if len(host) > 1 else host[0]
    na, nb = (re.sub(r"[^a-z0-9]+", "", re.sub(r"\(.*?\)", "", r["platform"].lower())) for r in (a, b))
    return brand(a) == brand(b) or na == nb


def _candidates(found: List[dict], username: str, pictures: Dict[frozenset, bool]) -> Iterable[tuple]:
    """Pairs with anything to compare; comparing all pairs of 1,000 accounts
    where 50 say something would be wasted."""
    telling = [r for r in found if (r.get("profile") or {}).keys() - {"compared"} or r.get("bio_links")
               or r.get("location_countries") or r.get("email_tied") or any(r["platform"] in k for k in pictures)]
    yield from combinations(telling, 2)
    # A silent account can still be named by one that speaks: "A links to B".
    spoken = {id(r) for r in telling}
    silent = [r for r in found if id(r) not in spoken]
    for a in telling:
        links = {_address(x) for x in (a.get("profile") or {}).get("links", [])}
        for b in silent:
            if (_address(b.get("url", "")) or None) in links or (a.get("bio_links") and _declared(a, b, username)):
                yield a, b


def group(found: List[dict], username: str, phash_matches: Iterable[dict] = ()) -> dict:
    """
    {"people": [...], "unknown": [platform], "username": rarity}. Each person:
    {"name", "place", "since", "accounts": [{"platform", "url", "why", ...}],
    "says", "sure", "names"}; people with one account are profiles that stand
    alone. The owner of the address you gave comes first, then the surest
    groups, the largest first.
    """
    listed = [r for r in found if r.get("found")]
    found, twins = _fold(listed)
    level = rarity.level(username) if username else rarity.COMMON
    pictures = {frozenset((m["platform_a"], m["platform_b"])): True for m in phash_matches or ()
                if m.get("platform_a") and m.get("platform_b")}
    pairs = []
    against = set()
    for a, b in _candidates(found, username, pictures):
        if _one_site(a, b):
            continue                       # one account listed twice proves nothing
        c = compare(a, b, username, level, pictures)
        key = frozenset((a["platform"], b["platform"]))
        if c["differs"]:
            against.add(key)
        if c["points"] >= TIE:
            pairs.append((c["points"], a["platform"], b["platform"], c))
    pairs.sort(key=lambda t: (-t[0], t[1].lower(), t[2].lower()))

    of: Dict[str, int] = {}
    groups: Dict[int, List[str]] = {}
    ties: Dict[int, List[tuple]] = {}
    for points, a, b, c in pairs:
        ga, gb = of.get(a), of.get(b)
        if ga is not None and ga == gb:
            ties[ga].append((points, a, b, c))
            continue
        left = groups.get(ga, [a]) if ga is not None else [a]
        right = groups.get(gb, [b]) if gb is not None else [b]
        clash = any(frozenset((x, y)) in against for x in left for y in right)
        if clash and not any(p in c["agrees"] for p in _PROOF):
            continue
        gid = ga if ga is not None else gb if gb is not None else len(groups) + len(of) + 1
        merged = left + [y for y in right if y not in left]
        kept = (ties.pop(ga, []) if ga is not None else []) + (ties.pop(gb, []) if gb is not None else [])
        for g in (ga, gb):
            if g is not None:
                groups.pop(g, None)
        groups[gid], ties[gid] = merged, kept + [(points, a, b, c)]
        for x in merged:
            of[x] = gid

    by = {r["platform"]: r for r in found}
    people = [_person([by[p] for p in members], ties[g], against, username) for g, members in groups.items()]
    # A profile that says who it is but is tied to nothing stands on its own.
    for r in found:
        name = (r.get("profile") or {}).get("name", "")
        if r["platform"] not in of and (_full(name, username) or r.get("email_tied")):
            people.append(_person([r], [], against, username))
    def owner(p):
        return any(by[a["platform"]].get("email_tied") for a in p["accounts"])
    people.sort(key=lambda p: (not owner(p), len(p["accounts"]) == 1, p["sure"] != PROBABLY, -len(p["accounts"]),
                               -p["strength"], p["name"].lower()))
    placed = {a["platform"] for p in people for a in p["accounts"]}
    return {"schema": SCHEMA, "username": rarity.describe(username) if username else None, "people": people,
            "unknown": sorted((r["platform"] for r in found if r["platform"] not in placed), key=str.lower),
            "same_page": twins,
            "note": "Groups are probable, from what profiles say about themselves. A profile can be copied."}


def _person(members: List[dict], ties: List[tuple], against: set, username: str) -> dict:
    profiles = [r.get("profile") or {} for r in members]
    names: Dict[str, int] = {}
    for p in profiles:
        if p.get("name"):
            names[p["name"]] = names.get(p["name"], 0) + 1
    ranked = sorted(names, key=lambda n: (-bool(_full(n, username)), -names[n], len(n)))
    places = [p["place"] for p in profiles if p.get("place")]
    made = sorted(r.get("account_made") or p.get("made") or "" for r, p in zip(members, profiles))
    made = [m for m in made if m]
    best: Dict[str, tuple] = {}
    for points, a, b, c in sorted(ties, key=lambda t: -t[0]):
        for me, other in ((a, b), (b, a)):
            best.setdefault(me, (points, other, c))
    accounts = []
    for r, p in zip(members, profiles):
        points, other, c = best.get(r["platform"], (0, "", {"agrees": []}))
        why = [w for w in c["agrees"] if not w.startswith("same username")]
        accounts.append({
            "platform": r["platform"], "url": r.get("url", ""), "points": points, "with": other,
            "why": ([r["email_tied"]] if r.get("email_tied") else [])
                   + [_seen_from(w, r["platform"], other) for w in why if w != "same email address"],
            "says": {k: v for k, v in p.items() if k != "compared"},
        })
    accounts.sort(key=lambda a: (-a["points"], a["platform"].lower()))
    weakest = min((a["points"] for a in accounts), default=0)
    return {
        "name": ranked[0] if ranked else "", "names": ranked, "place": max(places, key=places.count) if places else "",
        "since": made[0] if made else "", "accounts": accounts, "strength": weakest,
        "sure": PROBABLY if len(accounts) > 1 and weakest >= 4 else MAYBE if len(accounts) > 1 else "on its own",
        "bio": next((p["bio"] for p in profiles if p.get("bio")), ""),
        "links": sorted({x for p in profiles for x in p.get("links", [])})[:10],
        "emails": sorted({p["email"] for p in profiles if p.get("email")}),
        "ties": [{"a": a, "b": b, "points": points, "agrees": c["agrees"], "differs": c["differs"]}
                 for points, a, b, c in sorted(ties, key=lambda t: -t[0])[:200]],
    }


def _seen_from(why: str, me: str, other: str) -> str:
    """'GitHub links to Dev.to' said from one side: 'links to Dev.to'."""
    if why == f"{me} links to {other}":
        return f"links to {other}"
    if why == f"{other} links to {me}":
        return f"linked from {other}"
    if why == "link to each other":
        return f"links to {other}, which links back"
    if why.startswith("same full name"):
        return f"same full name as {other}"
    return f"{why.split(' (')[0]} as {other}" if why.startswith("same") else why


def with_address(found: List[dict], email_found: List[dict], username: str) -> List[dict]:
    """The accounts of the username scan plus what public directories say the
    email address owns. When both name one account, it is marked as tied to
    the address instead of being listed twice."""
    out = list(found)
    here = {_address(r.get("url", "")): r for r in found}
    names = {r["platform"] for r in found}
    for e in email_found:
        if e.get("source") != "directory":
            continue
        same = here.get(_address(e.get("url", "")))
        if same is not None:
            same["email_tied"] = same.get("email_tied") or e["email_tied"]
            continue
        if e["platform"] in names:
            e = dict(e, platform=f"{e['platform']} ({e.get('username_there') or 'by email'})")
        names.add(e["platform"])
        out.append(e)
    return out


def headline(p: dict) -> str:
    """'Jane Roe, Bengaluru, since 2014', or what the group is known by."""
    parts = [p.get("name") or "no name given", p.get("place", ""), f"since {p['since'][:4]}" if p.get("since") else ""]
    return ", ".join(x for x in parts if x)


# The same answer for every output: text, HTML, spreadsheet, other programs

def real_groups(who: Optional[dict]) -> List[dict]:
    """People with several accounts, or one that the given address owns."""
    return [p for p in (who or {}).get("people", []) if len(p["accounts"]) > 1
            or any("address you gave" in w for a in p["accounts"] for w in a["why"])]


def verdict(p: dict) -> str:
    return "owns the address" if len(p["accounts"]) == 1 else p["sure"]


def person_of(who: Optional[dict]) -> Dict[str, dict]:
    """{platform: {"n", "label", "sure"}} for the accounts in a group."""
    out = {}
    for n, p in enumerate(real_groups(who), 1):
        for a in p["accounts"]:
            out[a["platform"]] = {"n": n, "label": f"Person {n}: {headline(p)}", "sure": verdict(p)}
    for twin, kept in ((who or {}).get("same_page") or {}).items():
        if kept in out:
            out.setdefault(twin, out[kept])
    return out


def brief(who: Optional[dict], most: int = 20) -> dict:
    """The part another program needs: who, which accounts, and why."""
    groups = real_groups(who)
    alone = [p for p in (who or {}).get("people", []) if p not in groups]
    return {
        "groups": [{"name": p["name"], "names": p["names"], "place": p["place"], "since": p["since"], "verdict": verdict(p),
                    "accounts": [{"platform": a["platform"], "url": a["url"], "why": a["why"]} for a in p["accounts"]],
                    "contradictions": sorted({d for t in p["ties"] for d in t["differs"]})}
                   for p in groups[:most]],
        "say_who_they_are": [{"name": p["name"], "platform": p["accounts"][0]["platform"], "url": p["accounts"][0]["url"]}
                             for p in alone[:most * 5]],
        "not_enough_to_say": len((who or {}).get("unknown", [])),
        "username": (who or {}).get("username"),
        "note": (who or {}).get("note", ""),
    }


def text_lines(who: Optional[dict], directories: Iterable[dict] = ()) -> List[str]:
    out = []
    groups = real_groups(who)
    if groups:
        out += ["", "-" * 60, "  WHO THE ACCOUNTS PROBABLY BELONG TO", "-" * 60]
        for n, p in enumerate(groups, 1):
            out.append(f"\n  {n}. {verdict(p)}: {headline(p)}")
            for a in p["accounts"]:
                out.append(f"     {a['platform']:<22} {'; '.join(a['why'])}")
                out.append(f"     {'':<22} {a['url']}")
            out += [f"     But: {d}" for d in sorted({d for t in p["ties"] for d in t["differs"]})]
        out += ["", f"  {who['note']}"]
    rows = list(directories or ())
    if rows:
        out += ["", "-" * 60, "  PUBLIC DIRECTORIES ASKED ABOUT THE ADDRESS", "-" * 60]
        for r in rows:
            by = "confirmed by the owner" if r["written_by"] == "owner" else "anyone can write this"
            out.append(f"  {r['directory']}: {r['status'] if not r['found'] else by}")
            for f in r["found"]:
                said = ", ".join(str(f["says"][k]) for k in ("username", "name", "place") if f["says"].get(k))
                out.append(f"     {said or 'has an entry'}  {f['url']}")
    return out


def to_html(who: Optional[dict], directories: Iterable[dict] = (), address: str = "", email: str = "") -> str:
    """The first section of the report and of the dossier. Every value is
    escaped; only http(s) addresses become links."""
    from html import escape as e

    def link(url):
        return (f'<a href="{e(url)}" rel="noopener noreferrer">{e(url)}</a>'
                if re.match(r"(?i)^https?://", url or "") else e(url or ""))
    groups = real_groups(who)
    alone = [p for p in (who or {}).get("people", []) if p not in groups]
    unknown = (who or {}).get("unknown", [])
    out = []
    if groups or alone or unknown:
        out.append("<h2>Who the accounts probably belong to</h2>")
        name = (who or {}).get("username")
        if name:
            out.append(f'<p class="note">The username {e(name["username"])} is {e(name["level"])}: {e(name["meaning"])}.</p>')
    for n, p in enumerate(groups, 1):
        rows = "".join(f'<tr><td>{e(a["platform"])}</td><td>{e("; ".join(a["why"]) or "same name")}</td>'
                       f'<td class="url">{link(a["url"])}</td></tr>' for a in p["accounts"])
        but = "".join(f'<p class="but">But: {e(d)}</p>' for d in sorted({d for t in p["ties"] for d in t["differs"]}))
        out.append(f'<div class="person"><h3>{n}. {e(headline(p))}</h3><p class="{"maybe" if p["sure"] == MAYBE else "sure"}">{e(verdict(p).capitalize())}, '
                   f'{len(p["accounts"])} account{"s" if len(p["accounts"]) != 1 else ""}</p>'
                   + (f'<p class="said">{e(p["bio"][:300])}</p>' if p["bio"] else "")
                   + f'<table><tr><th>Site</th><th>Why it is in this group</th><th>Address</th></tr>{rows}</table>{but}</div>')
    if groups:
        out.append('<p class="note">Groups come from what the profiles say about themselves. A profile can be copied: '
                   'check before you act on it.</p>')
    elif alone or unknown:
        out.append("<p>Nothing ties any of these accounts to each other.</p>")
    if alone:
        out.append(f"<h3>Say who they are, tied to nothing else ({len(alone)})</h3><ul>" + "".join(
            f'<li>{e(headline(p))} on {e(p["accounts"][0]["platform"])}</li>' for p in alone) + "</ul>")
    if unknown:
        out.append(f'<h3>Not enough to say ({len(unknown)})</h3><p class="note">{e(", ".join(unknown))}</p>')
    rows = list(directories or ())
    if rows:
        body = ""
        for r in rows:
            by = "Its owner" if r["written_by"] == "owner" else "Anyone"
            if not r["found"]:
                body += f'<tr><td>{e(r["directory"])}</td><td>{e("nothing" if r["status"] == "none" else r["status"])}</td><td>{by}</td><td></td></tr>'
            for f in r["found"]:
                said = "; ".join(f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else v}"
                                 for k, v in f["says"].items() if k != "avatar")
                body += (f'<tr><td>{e(r["directory"])}</td><td>{e(said or "has an entry")}</td><td>{by}</td>'
                         f'<td class="url">{link(f["url"])}</td></tr>')
        out.append(f"<h2>What is public about {e(email)}</h2>" + (f"<p>{e(address)}</p>" if address else "")
                   + f"<table><tr><th>Directory</th><th>It says</th><th>Who can write it</th><th>Address</th></tr>{body}</table>")
    return "\n".join(out)
