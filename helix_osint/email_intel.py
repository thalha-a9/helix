"""
Helix: what is public about an email address.

  directories()   asks public directories that publish addresses. Each answer
                  says who could have written it:
                    owner    only someone who confirmed the address could
                             (Gravatar, GitHub's verified addresses, ORCID,
                             Launchpad, keys.openpgp.org)
                    anyone   anybody can write any address there (PGP keys on
                             keyserver.ubuntu.com, the author line of a
                             commit, the From line of a mailing list)
                  "anyone" answers are leads and tie nothing.
  address_facts() what the address itself says: provider, throwaway or shared
                  mailbox, mail servers. Only the domain is asked about.
  codes()         the picture codes made from the address. A profile page
                  that shows one was set up with this address, and finding it
                  takes no request at all: the page is already here.
  usernames()     the usernames the address suggests, most likely first.

What is never done: a sign-up, login, password-reset or one-time-code form, a
connection to the person's mail server, or working out an address from its
picture code. Nothing here can be noticed by the owner of the address.
"""

import asyncio
import hashlib
import json
import os
import random
import re
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import quote

import aiohttp

from helix_osint import email_sources, netconfig, rarity

OWNER, ANYONE = email_sources.OWNER, email_sources.ANYONE
TIMEOUT = aiohttp.ClientTimeout(total=15, connect=8)
_LIST = Path(__file__).parent / "data" / "throwaway_domains.txt"   # disposable-email-domains, CC0

# name, what it is sent, who can write there
DIRECTORIES = (
    ("Gravatar", "a code of the address", OWNER),
    ("Libravatar", "a code of the address", OWNER),
    ("GitHub accounts", "the address", OWNER),
    ("GitHub commits", "the address", ANYONE),
    ("ORCID", "the address", OWNER),
    ("Launchpad", "the address", OWNER),
    ("OpenPGP keys (verified)", "the address", OWNER),
    ("OpenPGP keys (open)", "the address", ANYONE),
    ("Kernel mailing lists", "the address", ANYONE),
) + tuple(x[:3] for x in email_sources.SOURCES)

_FREE = {
    "gmail.com": "Gmail", "googlemail.com": "Gmail", "outlook.com": "Outlook", "hotmail.com": "Outlook",
    "live.com": "Outlook", "msn.com": "Outlook", "yahoo.com": "Yahoo", "yahoo.co.in": "Yahoo", "ymail.com": "Yahoo",
    "rocketmail.com": "Yahoo", "icloud.com": "iCloud", "me.com": "iCloud", "mac.com": "iCloud",
    "proton.me": "Proton", "protonmail.com": "Proton", "pm.me": "Proton", "aol.com": "AOL", "gmx.com": "GMX",
    "gmx.de": "GMX", "gmx.net": "GMX", "web.de": "WEB.DE", "mail.ru": "Mail.ru", "yandex.ru": "Yandex",
    "yandex.com": "Yandex", "zoho.com": "Zoho", "zohomail.in": "Zoho", "rediffmail.com": "Rediffmail",
    "tutanota.com": "Tuta", "tuta.com": "Tuta", "tuta.io": "Tuta", "fastmail.com": "Fastmail", "hey.com": "HEY",
    "mail.com": "mail.com", "qq.com": "QQ Mail", "163.com": "NetEase", "126.com": "NetEase", "naver.com": "Naver",
}
_MX = (("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
       ("outlook.com", "Microsoft 365"), ("protonmail.ch", "Proton"), ("zoho.", "Zoho"),
       ("messagingengine.com", "Fastmail"), ("yandex.", "Yandex"), ("icloud.com", "iCloud"),
       ("mimecast.com", "Mimecast"), ("pphosted.com", "Proofpoint"), ("secureserver.net", "GoDaddy"),
       ("ovh.net", "OVH"), ("mailgun.org", "Mailgun"), ("cloudflare.net", "Cloudflare forwarding"),
       ("improvmx.com", "ImprovMX forwarding"), ("migadu.com", "Migadu"))
_SHARED = {"info", "admin", "administrator", "contact", "hello", "support", "help", "sales", "office", "team",
           "mail", "email", "webmaster", "postmaster", "hostmaster", "abuse", "security", "billing", "accounts",
           "jobs", "careers", "hr", "press", "media", "marketing", "noreply", "no-reply", "donotreply",
           "service", "enquiries", "inquiries", "feedback", "privacy", "legal", "root", "staff", "newsletter"}


# Services that forward mail and keep the real address hidden
_RELAY = {"privaterelay.appleid.com": "Apple Hide My Email", "mozmail.com": "Firefox Relay", "duck.com": "DuckDuckGo",
          "simplelogin.com": "SimpleLogin", "simplelogin.co": "SimpleLogin", "slmail.me": "SimpleLogin",
          "aleeas.com": "SimpleLogin", "passmail.net": "Proton Pass", "passinbox.com": "Proton Pass",
          "anonaddy.com": "addy.io", "anonaddy.me": "addy.io", "addy.io": "addy.io",
          "marketplace.amazon.com": "Amazon Marketplace", "guest.booking.com": "Booking.com",
          "guest.airbnb.com": "Airbnb", "members.ebay.com": "eBay", "reply.craigslist.org": "Craigslist"}
_OFFICIAL = (("a government address", re.compile(r"(?:^|\.)(?:gov|mil|gov\.[a-z]{2}|gob\.[a-z]{2}|gouv\.fr|nic\.in|mil\.[a-z]{2})$")),
             ("a school or university address", re.compile(r"(?:^|\.)(?:edu|(?:edu|ac)\.[a-z]{2}|res\.in)$")))
_SECOND = {"co", "com", "net", "org", "edu", "ac", "gov", "gob", "mil", "nic", "res", "or", "ne", "go", "firm", "gen", "ind"}
NEW_DOMAIN_DAYS = 180


def is_free(domain: str) -> bool:
    """A mail provider anyone can have an address at."""
    return domain in _FREE


def relay(domain: str) -> str:
    """The forwarding service behind a domain, "" when it is none we know."""
    parts = domain.split(".")
    return next((_RELAY[d] for i in range(len(parts) - 1) if (d := ".".join(parts[i:])) in _RELAY), "")


def registered_domain(domain: str) -> str:
    """'mail.example.co.in' gives 'example.co.in'."""
    parts = domain.split(".")
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in _SECOND else 2
    return ".".join(parts[-keep:])


def normal(email: str) -> str:
    return (email or "").strip().lower()


def spellings(email: str) -> List[str]:
    """The address, and the one behind a +tag or Gmail's ignored dots."""
    email = normal(email)
    local, _, domain = email.rpartition("@")
    out = [email]
    base = local.split("+", 1)[0]
    if base and base != local:
        out.append(f"{base}@{domain}")
    if domain in ("gmail.com", "googlemail.com"):
        out.append(f"{base.replace('.', '')}@gmail.com")
    return list(dict.fromkeys(out))


def codes(email: str) -> Dict[str, str]:
    """{picture code: address} for the address and its other spellings."""
    out = {}
    for e in spellings(email):
        out[hashlib.md5(e.encode(), usedforsecurity=False).hexdigest()] = e
        out[hashlib.sha256(e.encode()).hexdigest()] = e
    return out


@lru_cache(maxsize=1)
def _throwaway() -> frozenset:
    try:
        return frozenset(x.strip() for x in _LIST.read_text(encoding="utf-8").splitlines() if x.strip())
    except OSError:
        return frozenset()


def is_throwaway(domain: str) -> bool:
    parts = domain.lower().split(".")
    return any(".".join(parts[i:]) in _throwaway() for i in range(len(parts) - 1))


def usernames(email: str) -> List[dict]:
    """[{"username", "bits", "level"}], most likely first; [] for a shared
    mailbox such as info@, whose name is nobody's."""
    local = normal(email).rpartition("@")[0].split("+", 1)[0]
    if local in _SHARED or not re.search(r"[a-z]", local):
        return []
    out = [local]
    parts = [p for p in re.split(r"[._-]+", local) if p]
    if len(parts) > 1:
        out += ["".join(parts), "_".join(parts), "-".join(parts)]
        if len(parts) == 2 and len(parts[1]) > 2:
            out.append(parts[0][0] + parts[1])
    else:
        bare = re.sub(r"\d+$", "", local)
        if len(bare) > 4 and bare != local:
            out.append(bare)
    names = [n for n in dict.fromkeys(out) if re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,49}", n)]
    return [{"username": n, "bits": rarity.bits(n), "level": rarity.level(n)} for n in names]


# The address itself

async def address_facts(email: str, session: Optional[aiohttp.ClientSession] = None) -> dict:
    email = normal(email)
    local, _, domain = email.rpartition("@")
    facts = {"domain": domain, "provider": _FREE.get(domain, ""), "free": domain in _FREE,
             "throwaway": is_throwaway(domain), "shared_mailbox": local.split("+")[0] in _SHARED,
             "tag": local.split("+", 1)[1] if "+" in local else "", "accepts_mail": True if domain in _FREE else None,
             "relay": relay(domain), "kind": next((k for k, p in _OFFICIAL if p.search(domain)), ""), "registered": "",
             "status": "ok"}
    if domain in _FREE:
        return facts
    own = session is None
    session = session or netconfig.new_session()
    since = asyncio.ensure_future(_registered(session, domain))
    try:
        async with session.get("https://dns.google/resolve", params={"name": domain, "type": "MX"},
                               headers=_agent(), timeout=TIMEOUT) as r:
            data = json.loads(await r.text())
        hosts = [a.get("data", "").split()[-1].rstrip(".").lower() for a in data.get("Answer") or []
                 if a.get("type") == 15 and a.get("data")]
        if data.get("Status") in (0, 3):
            facts["accepts_mail"] = any(hosts)
            facts["domain_exists"] = data.get("Status") == 0
            facts["provider"] = next((name for key, name in _MX for h in hosts if key in h), hosts[0] if any(hosts) else "")
        else:
            facts["status"] = "mail servers not checked"
    except Exception as e:
        facts["status"] = f"mail servers not checked: {_why(e)}"
    finally:
        facts["registered"] = await since
        if own:
            await session.close()
    return facts


async def _registered(session, domain: str) -> str:
    """The day the domain was registered, from its registry; "" when unknown."""
    try:
        d = json.loads(await _get(session, f"https://rdap.org/domain/{quote(registered_domain(domain))}", accept="application/rdap+json") or "{}")
        return next((str(e.get("eventDate") or "")[:10] for e in d.get("events") or [] if e.get("eventAction") == "registration"), "")
    except Exception:                     # many country registries do not answer
        return ""


def _is_new(day: str) -> bool:
    try:
        return (date.today() - date.fromisoformat(day)).days < NEW_DOMAIN_DAYS
    except ValueError:
        return False


def facts_line(f: dict) -> str:
    """'jane's mail is at Google Workspace' in a few words."""
    if f.get("throwaway"):
        return "a throwaway address: made to be used once"
    if f.get("domain_exists") is False:
        return f"{f['domain']} does not exist: this address cannot receive mail"
    if f.get("accepts_mail") is False:
        return f"{f['domain']} has no mail servers: this address cannot receive mail"
    if f.get("relay"):
        return f"a forwarding address from {f['relay']}: the owner's real address is hidden behind it"
    kind = f"a personal {f['provider']} address" if f.get("free") else (
        f"{f.get('kind') or 'an address'} at {f['domain']}" + (f", hosted by {f['provider']}" if f.get("provider") else ""))
    if f.get("registered"):
        kind += f", a domain registered on {f['registered']}" + (" (new)" if _is_new(f["registered"]) else "")
    return kind + (", a shared mailbox and not one person" if f.get("shared_mailbox") else "")


# Directories

def _agent(accept: str = "application/json") -> dict:
    from helix_osint.checker import _headers
    h = {k: v for k, v in _headers().items() if k.lower() == "user-agent"}
    h["Accept"] = accept
    return h


def _why(e: Exception) -> str:
    if isinstance(e, asyncio.TimeoutError):
        return "timed out"
    return netconfig.redact(str(e))[:60] or type(e).__name__


_Stop = email_sources.Stop


async def _get(session, url, accept="application/json", none=(404,), token: str = ""):
    """The body, or None when the source says it does not know the address."""
    headers = _agent(accept)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    async with session.get(url, headers=headers, timeout=TIMEOUT) as r:
        if r.status in none:
            return None
        if r.status in (403, 429):
            raise _Stop("rate limited")
        if r.status != 200:
            raise _Stop(f"HTTP {r.status}")
        return (await netconfig.read_body(r, 1024 * 1024)).decode("utf-8", "replace")


_account = email_sources.account


async def _gravatar(session, email):
    code = hashlib.sha256(email.encode()).hexdigest()
    body = await _get(session, f"https://api.gravatar.com/v3/profiles/{code}")
    if body is None:
        seen = await _picture(session, f"https://www.gravatar.com/avatar/{code}?d=404")
        return [_account("Gravatar", f"https://gravatar.com/{code}", code=code)] if seen else []
    d = json.loads(body)
    links = [a.get("url") for a in d.get("verified_accounts") or [] if isinstance(a, dict) and a.get("url")]
    links += [x.get("url") for x in d.get("links") or [] if isinstance(x, dict) and x.get("url")]
    return [_account("Gravatar", d.get("profile_url") or f"https://gravatar.com/{code}", name=d.get("display_name"),
                     place=d.get("location"), bio=" ".join(x for x in (d.get("job_title"), d.get("company"),
                                                                       d.get("description")) if x),
                     avatar=d.get("avatar_url"), links=[x for x in links if str(x).startswith("http")][:12],
                     code=code, made=str(d.get("registration_date") or "")[:10])]


async def _picture(session, url) -> bool:
    async with session.get(url, headers=_agent("image/*"), timeout=TIMEOUT) as r:
        if r.status in (200, 404):
            return r.status == 200
        raise _Stop(f"HTTP {r.status}")


async def _libravatar(session, email):
    code = hashlib.sha256(email.encode()).hexdigest()
    seen = await _picture(session, f"https://seccdn.libravatar.org/avatar/{code}?d=404&forcedefault=n")
    return [_account("Libravatar", f"https://www.libravatar.org/tools/check/?email={quote(email)}", code=code)] if seen else []


def _github_search(kind, email, extra=""):
    q = f"author-email:{email}" if kind == "commits" else f"{email} in:email"
    return f"https://api.github.com/search/{kind}?q={quote(q)}&per_page=30{extra}"


async def _github_accounts(session, email):
    """GitHub links a commit to an account only when the address is one that
    account confirmed, and lets a user (not an organisation) show only a
    confirmed address."""
    token = os.environ.get("GITHUB_TOKEN", "")
    commits, users = await asyncio.gather(_get(session, _github_search("commits", email), none=(404, 422), token=token),
                                          _get(session, _github_search("users", email), none=(404, 422), token=token))
    logins: Dict[str, int] = {}
    for i in json.loads(commits or "{}").get("items") or []:
        a, line = i.get("author") or {}, ((i.get("commit") or {}).get("author") or {}).get("email", "")
        if a.get("type") == "User" and normal(line) == email:
            logins[a["login"]] = logins.get(a["login"], 0) + 1
    for u in json.loads(users or "{}").get("items") or []:
        if u.get("type") == "User":
            logins[u["login"]] = logins.get(u["login"], 0) + 1
    out = []
    for x in sorted(logins, key=lambda k: -logins[k])[:3]:
        try:
            d = json.loads(await _get(session, f"https://api.github.com/users/{quote(x)}", token=token) or "{}")
        except (_Stop, ValueError, aiohttp.ClientError, asyncio.TimeoutError):
            d = {}                          # the tie stands without the details
        site = str(d.get("blog") or "")
        out.append(_account("GitHub", f"https://github.com/{x}", username=x, name=d.get("name"), bio=d.get("bio"),
                            place=d.get("location"), made=str(d.get("created_at") or "")[:10], avatar=d.get("avatar_url"),
                            links=[site if "://" in site else "https://" + site] if "." in site else []))
    return out


async def _github_commits(session, email):
    body = await _get(session, _github_search("commits", email), none=(404, 422), token=os.environ.get("GITHUB_TOKEN", ""))
    names: Dict[str, int] = {}
    for i in json.loads(body or "{}").get("items") or []:
        a = (i.get("commit") or {}).get("author") or {}
        if normal(a.get("email", "")) == email and a.get("name"):
            names[a["name"]] = names.get(a["name"], 0) + 1
    return [_account("GitHub commits", f"https://github.com/search?q=author-email%3A{quote(email)}&type=commits", name=n)
            for n in sorted(names, key=lambda k: -names[k])[:3]]


async def _orcid(session, email):
    d = json.loads(await _get(session, f"https://pub.orcid.org/v3.0/expanded-search/?q=email:{quote(email)}") or "{}")
    return [_account("ORCID", f"https://orcid.org/{r['orcid-id']}",
                     name=" ".join(x for x in (r.get("given-names"), r.get("family-names")) if x),
                     bio="; ".join((r.get("institution-name") or [])[:3]))
            for r in (d.get("expanded-result") or [])[:2] if r.get("orcid-id")]


async def _launchpad(session, email):
    d = json.loads(await _get(session, f"https://api.launchpad.net/1.0/people?ws.op=getByEmail&email={quote(email)}") or "null")
    if not isinstance(d, dict) or not d.get("name"):
        return []
    return [_account("Launchpad", f"https://launchpad.net/~{d['name']}", username=d["name"], name=d.get("display_name"),
                     made=str(d.get("date_created") or "")[:10])]


async def _openpgp(session, email):
    body = await _get(session, f"https://keys.openpgp.org/vks/v1/by-email/{quote(email)}", accept="*/*")
    if not body:
        return []
    m = re.search(r"^Comment: ([0-9A-F ]{40,60})$", body, re.M)
    return [_account("OpenPGP key", f"https://keys.openpgp.org/search?q={quote(email)}", key=m.group(1).replace(" ", "") if m else "yes")]


async def _keyserver(session, email):
    body = await _get(session, f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={quote(email)}", accept="*/*")
    names: Dict[str, int] = {}
    others: List[str] = []
    ours = False
    for line in (body or "").splitlines():
        if line.startswith("pub:"):
            ours, batch = False, []
        m = re.match(r"uid:([^:]*):", line)
        if not m:
            continue
        from urllib.parse import unquote
        uid = re.match(r"\s*(.*?)\s*(?:\([^)]*\)\s*)?<([^<>\s]+@[^<>\s]+)>", unquote(m.group(1)))
        if not uid:
            continue
        name, addr = uid.group(1), normal(uid.group(2))
        batch.append((name, addr))
        ours = ours or addr == email
        if ours:
            for n, a in batch:
                if a == email and n:
                    names[n] = names.get(n, 0) + 1
                elif a != email and a not in others:
                    others.append(a)
            batch = []
    url = f"https://keyserver.ubuntu.com/pks/lookup?op=index&search={quote(email)}"
    if not names and not others:
        if re.search(r"^pub:", body or "", re.M):
            raise _Stop("too many keys name this address to list them")
        return []
    top = sorted(names, key=lambda k: -names[k])[:2]
    return [_account("OpenPGP keys", url, name=top[0] if top else "", emails=others[:6])]


async def _lists(session, email):
    body = await _get(session, f"https://lore.kernel.org/all/?q=f:{quote(email)}&x=A", accept="application/atom+xml")
    names: Dict[str, int] = {}
    for n, e in re.findall(r"<author><name>([^<]*)</name><email>([^<]*)</email></author>", body or ""):
        if normal(e) == email and n and normal(n) != email:
            names[n] = names.get(n, 0) + 1
    if not names:
        return []
    return [_account("Kernel mailing lists", f"https://lore.kernel.org/all/?q=f:{quote(email)}", name=max(names, key=names.get))]


_ASK = {"Gravatar": _gravatar, "Libravatar": _libravatar, "GitHub accounts": _github_accounts,
        "GitHub commits": _github_commits, "ORCID": _orcid, "Launchpad": _launchpad,
        "OpenPGP keys (verified)": _openpgp, "OpenPGP keys (open)": _keyserver, "Kernel mailing lists": _lists}


def made_up(email: str) -> str:
    """An address nobody has: at the same domain, so that a source which says
    yes to a whole domain is caught too."""
    return "".join(random.choice("bcdfghjkmnpqrstvwxz23456789") for _ in range(16)) + "@" + email.rpartition("@")[2]


async def _ask_one(session, name: str, email: str) -> List[dict]:
    if name in _ASK:
        return await _ASK[name](session, email)
    fn = next(x[3] for x in email_sources.SOURCES if x[0] == name)
    return await fn(_getter(session), email)


def _getter(session):
    token = os.environ.get("GITHUB_TOKEN", "")

    async def get(url, **k):
        return await _get(session, url, token=token if url.startswith("https://api.github.com/") else "", **k)
    return get


async def _row(name: str, sent: str, who: str, answer) -> dict:
    row = {"directory": name, "sent": sent, "written_by": who, "status": "none", "found": []}
    try:
        row["found"] = await answer
        row["status"] = "found" if row["found"] else "none"
    except _Stop as e:
        row["status"] = f"not checked: {e}"
    except Exception as e:                        # an outage or a changed format
        row["status"] = f"not checked: {_why(e)}"
    return row


async def _checked(session, name: str, sent: str, email: str) -> List[dict]:
    """A source's answer. One of the newer sources that knows the address is
    also asked about a made-up one: if it knows that too, neither counts."""
    found = await _ask_one(session, name, email)
    if found and name not in _ASK and sent != email_sources.DOMAIN:
        try:
            fooled = await _ask_one(session, name, made_up(email))
        except Exception:                         # no second answer: the first one showed the address itself
            fooled = []
        if fooled:
            raise _Stop("it says yes to a made-up address too")
    return found


def _switched_off() -> dict:
    """{directory: why} that failed the last daily check."""
    from helix_osint import health
    off = health.load_switched_off().get("directories")
    return {k: str(v) for k, v in off.items()} if isinstance(off, dict) else {}


async def directories(email: str) -> List[dict]:
    """[{"directory", "sent", "written_by", "status", "found": [...]}], one
    per directory. status is "found", "none", or "not checked: why"."""
    email = normal(email)
    off = _switched_off()

    async def left_out(why):
        raise _Stop(f"left out, it failed the daily check ({why})")

    async with netconfig.new_session() as session:
        first = []
        if email_sources.issued(email):           # the site that gave out this address
            first.append(_row("The address itself", "the account's name or number", OWNER,
                              email_sources.issued_account(_getter(session), email)))
        rows = list(await asyncio.gather(*first, *(
            _row(n, sent, who, left_out(off[n]) if n in off else _checked(session, n, sent, email))
            for n, sent, who in DIRECTORIES)))
        keys = [k for r in rows if r["written_by"] == OWNER for f in r["found"]
                if re.fullmatch(r"[0-9A-Fa-f]{40}", k := str(f["says"].get("key") or ""))]
        if keys:
            rows.append(await _row("Keybase", "the PGP key's fingerprint", OWNER,
                                   email_sources.keybase(_getter(session), list(dict.fromkeys(keys)))))
    return rows


async def check_directories() -> Dict[str, dict]:
    """The daily test: {directory: {"state", "why"}}. Each is asked about a
    published role address it knows and about a made-up one."""
    async def one(session, name, sent):
        real = normal(email_sources.PROOF[name])
        fake = made_up(real)
        if sent == email_sources.DOMAIN:
            fake = f"x@{fake.partition('@')[0]}.com"
        elif name == "Google Calendar":           # its own calendar domain answers 500 to an unknown name
            fake = made_up("x@gmail.com")
        a = await _row(name, sent, "", _ask_one(session, name, fake))
        if a["found"]:
            return {"state": "broken", "why": "says yes to a made-up address"}
        b = await _row(name, sent, "", _ask_one(session, name, real))
        why = next((r["status"].partition(": ")[2] for r in (b, a) if r["status"].startswith("not checked")), "")
        if b["found"]:
            return {"state": "works", "why": why}
        return {"state": "blocked", "why": why} if why else {"state": "unsure", "why": "did not find its test address"}
    async with netconfig.new_session() as session:
        done = await asyncio.gather(*(one(session, n, sent) for n, sent, _ in DIRECTORIES))
    return {d[0]: r for d, r in zip(DIRECTORIES, done)}


def said(says: dict) -> str:
    """What an entry says, in one line."""
    return ", ".join(str(says[k]) for k in ("username", "name", "place", "note") if says.get(k))


def as_accounts(rows: List[dict]) -> List[dict]:
    """The owner-confirmed answers as found accounts of the address, in the
    shape every other result has, so grouping and reports treat them alike."""
    out, seen = [], set()
    for row in rows:
        if row["written_by"] != OWNER:
            continue
        for f in row["found"]:
            if f["url"].lower() in seen:
                continue
            seen.add(f["url"].lower())
            says = dict(f["says"])
            out.append({
                "platform": f["platform"], "url": f["url"], "found": True, "error": None, "confidence": "high",
                "category": "developer" if f["platform"].startswith(
                    ("GitHub", "GitLab", "Launchpad", "OpenPGP key", "Hex.pm", "Code review", "Bug tracker", "CPAN", "SourceForge")) else "other",
                "color": "#1E8CBE", "source": "directory", "target_type": "email", "bio_links": {},
                "avatar_url": says.get("avatar"), "account_made": says.get("made") or "",
                "username_there": says.pop("username", ""), "email_tied": "shows the address you gave",
                "profile": {**{k: v for k, v in says.items() if k in ("name", "bio", "avatar", "place", "made", "links", "code")},
                            "compared": True},
            })
    return out


def merge(raw: List[dict], rows: List[dict]) -> List[dict]:
    """The email results with the directories' accounts added; every
    directory asked is a result, so "not checked" is never read as "none"."""
    found = as_accounts(rows)
    have = {r["platform"] for r in found}
    out = [r for r in raw if r["platform"] not in have] + found
    for row in rows:
        if row["written_by"] == OWNER and not row["found"]:
            name = {"GitHub accounts": "GitHub", "OpenPGP keys (verified)": "OpenPGP key"}.get(row["directory"], row["directory"])
            if name not in {r["platform"] for r in out}:
                out.append({"platform": name, "url": "", "category": "other", "color": "#1E8CBE", "found": False,
                            "error": row["status"] if row["status"].startswith("not checked") else None,
                            "confidence": "high", "bio_links": {}, "target_type": "email", "source": "directory"})
    return out


def owner_usernames(rows: List[dict]) -> List[str]:
    """Usernames of accounts whose owner confirmed the address."""
    return list(dict.fromkeys(f["says"]["username"] for r in rows if r["written_by"] == OWNER
                              for f in r["found"] if f["says"].get("username")))


def tie_pages(found: List[dict], email: str) -> int:
    """Mark the found accounts whose page carries the address's picture code
    or shows the address. No request. Returns how many."""
    want, same = codes(email), set(spellings(email))
    n = 0
    for r in found:
        p = r.get("profile") or {}
        if p.get("code") in want:
            r["email_tied"] = "its picture is made from the address you gave"
        elif p.get("email") and normal(p["email"]) in same:
            r["email_tied"] = "shows the address you gave"
        n += bool(r.get("email_tied"))
    return n
