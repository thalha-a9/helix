"""
Helix: public places that record an email address, beyond the first nine in
email_intel.

Each source is one function. It gets `get`, which fetches an address with
Helix's own user agent and returns the body (None when the source says it does
not know the address), and the email address in lower case. It returns a list
of account(...) entries, and counts something only when the answer itself
carries the address or its picture code. A search that ignores what it was
asked, or matches loosely, therefore finds nothing.

SOURCES lists them with what each is sent and who could have written the
answer. PROOF has one published role address per source, which the daily check
asks for together with a made-up one. docs/EMAIL_SOURCES.md explains each.
"""

import asyncio
import hashlib
import html
import json
import re
from typing import Dict, List
from urllib.parse import quote, unquote

OWNER, ANYONE = "owner", "anyone"
HOST_SECONDS = 12          # one slow server among several does not hold up the answer


class Stop(Exception):
    """The source gave no clear answer; the text says why."""


def account(platform, url, **says) -> dict:
    return {"platform": platform, "url": url, "says": {k: v for k, v in says.items() if v}}


def _q(text: str) -> str:
    return quote(text, safe="")


def _same(a, email: str) -> bool:
    return str(a or "").strip().lower() == email


def _most(names: Dict[str, int]) -> str:
    return max(names, key=names.get) if names else ""


def _times(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


async def _each(hosts, one) -> List[dict]:
    """one(host) for every server at the same time. A server that fails is
    named when the others found nothing: that is not a "no"."""
    done = await asyncio.gather(*(asyncio.wait_for(one(h), HOST_SECONDS) for h in hosts), return_exceptions=True)
    found = [f for d in done if isinstance(d, list) for f in d]
    failed = [h.split("/")[0] for h, d in zip(hosts, done) if isinstance(d, Exception)]
    if failed and not found:
        raise Stop("no answer from " + ", ".join(failed[:3]) + (f" and {len(failed) - 3} more" if len(failed) > 3 else "")
                   + (f"; nothing on the other {len(hosts) - len(failed)}" if len(failed) < len(hosts) else ""))
    return found


# Only someone who confirmed the address, or controls the account, could write these

async def hexpm(get, email):
    """Hex answers by address only when it is confirmed and made public."""
    d = json.loads(await get(f"https://hex.pm/api/users/{_q(email)}") or "{}")
    if not _same(d.get("email"), email) or not d.get("username"):
        return []
    links = [u for u in (d.get("handles") or {}).values() if str(u).startswith("http")]
    return [account("Hex.pm", f"https://hex.pm/users/{d['username']}", username=d["username"], name=d.get("full_name"),
                    made=str(d.get("inserted_at") or "")[:10], links=links[:8],
                    note=_times(len(d["packages"]), "package") if d.get("packages") else "")]


GERRIT = ("chromium-review.googlesource.com", "android-review.googlesource.com", "go-review.googlesource.com",
          "review.opendev.org", "gerrit.wikimedia.org/r", "gerrit.libreoffice.org", "review.lineageos.org",
          "gerrit.osmocom.org")


async def gerrit(get, email):
    async def one(host):
        body = await get(f"https://{host}/changes/?q=owner:%22{_q(email)}%22&n=1&o=DETAILED_ACCOUNTS", none=(400, 404))
        for change in json.loads((body or "[]").removeprefix(")]}'")):
            o = change.get("owner") or {}
            if _same(o.get("email"), email):
                return [account(f"Code review ({host.split('/')[0]})", f"https://{host}/q/owner:{_q(email)}",
                                username=o.get("username"), name=o.get("name"),
                                note="last change " + str(change.get("updated") or "")[:10] if change.get("updated") else "")]
        return []
    return await _each(GERRIT, one)


# Trackers that show the whole address. Three took in reports from an older,
# mail-driven tracker, which made accounts from From lines, so only reports
# filed after that move count.
BUGZILLA = {"bugzilla.mozilla.org": "", "bugs.kde.org": "2003-01-01", "bugs.winehq.org": "", "bugzilla.suse.com": "",
            "bugs.documentfoundation.org": "", "bugs.freebsd.org/bugzilla": "2014-07-01",
            "gcc.gnu.org/bugzilla": "2004-01-01", "sourceware.org/bugzilla": "2005-01-01"}


async def bugzilla(get, email):
    async def one(host):
        since = f"&creation_time={BUGZILLA[host]}T00:00:00Z" if BUGZILLA[host] else ""
        body = await get(f"https://{host}/rest/bug?creator={_q(email)}{since}&limit=1"
                         "&include_fields=id,creator,creator_detail,creation_time", none=(400, 404))
        for b in json.loads(body or "{}").get("bugs") or []:
            who = b.get("creator_detail") or {}
            if _same(who.get("email"), email):
                name = who.get("real_name") or ""
                return [account(f"Bug tracker ({host.split('/')[0]})",
                                f"https://{host}/buglist.cgi?emailreporter1=1&emailtype1=equals&query_format=advanced&email1={_q(email)}",
                                name="" if _same(name, email) else name,
                                note=f"filed bug {b.get('id')} on {str(b.get('creation_time') or '')[:10]}")]
        return []
    return await _each(tuple(BUGZILLA), one)


async def archive_uploads(get, email):
    d = json.loads(await get("https://archive.org/advancedsearch.php?q=" + _q(f'uploader:"{email}"')
                             + "&fl[]=identifier&rows=1&output=json") or "{}").get("response") or {}
    if not d.get("docs"):
        return []
    item = d["docs"][0]["identifier"]
    m = json.loads(await get(f"https://archive.org/metadata/{_q(item)}/metadata/uploader") or "{}")
    if not _same(m.get("result"), email):         # the search splits an address into words
        return []
    page = await get(f"https://archive.org/details/{_q(item)}", accept="text/html") or ""
    name = re.search(r'/details/@([^"/?#]+)"[^>]*class="item-upload-info__uploader-name"', page)
    user = html.unescape(unquote(name.group(1))) if name else ""
    return [account("Internet Archive", f"https://archive.org/details/@{_q(user)}" if user else f"https://archive.org/details/{item}",
                    username=user, note=_times(int(d.get("numFound") or 1), "upload"))]


async def mailvelope(get, email):
    """This server lists an address only after a mail sent to it was answered."""
    body = await get(f"https://keys.mailvelope.com/pks/lookup?op=index&options=mr&search={_q(email)}", accept="*/*") or ""
    key = re.search(r"^pub:([0-9A-Fa-f]{16,64}):", body, re.M)
    for line in re.findall(r"^uid:([^:]*)", body, re.M):
        uid = re.match(r"\s*(.*?)\s*<?([^<>\s]+@[^<>\s]+)>?\s*$", unquote(line))
        if key and uid and _same(uid.group(2), email):
            return [account("Mailvelope key", f"https://keys.mailvelope.com/pks/lookup?op=get&search={_q(email)}",
                            name=uid.group(1), key=key.group(1).upper())]
    return []


async def google_calendar(get, email):
    """A calendar its owner made public. Only its name, time zone and number of
    entries are kept, never what the entries say."""
    body = await get(f"https://calendar.google.com/calendar/ical/{_q(email)}/public/basic.ics", accept="text/calendar")
    if not (body or "").startswith("BEGIN:VCALENDAR"):
        return []

    def field(name):
        m = re.search(rf"^{name}:(.*?)\r?$", body, re.M)
        return m.group(1).replace("\\,", ",").strip() if m else ""
    n, name, zone = body.count("BEGIN:VEVENT"), field("X-WR-CALNAME"), field("X-WR-TIMEZONE")
    whole = "END:VCALENDAR" in body[-200:]
    said = [f"time zone {zone}" if zone else "", (_times(n, "entry").replace("entrys", "entries") if whole else f"over {n} entries")]
    return [account("Google Calendar", f"https://calendar.google.com/calendar/embed?src={_q(email)}",
                    name="" if _same(name, email) else name, note=", ".join(x for x in said if x))]


# Anyone could have written these: leads

async def cpan(get, email):
    d = json.loads(await get("https://fastapi.metacpan.org/v1/author/_search?q=" + _q(f'email:"{email}"') + "&size=3") or "{}")
    out = []
    for h in (d.get("hits") or {}).get("hits") or []:
        s = h.get("_source") or {}
        mails = s.get("email") or []
        if any(_same(m, email) for m in ([mails] if isinstance(mails, str) else mails)):
            out.append(account("CPAN", f"https://metacpan.org/author/{s.get('pauseid')}", username=str(s.get("pauseid") or "").lower(),
                               name=s.get("name"), place=", ".join(x for x in (s.get("city"), s.get("country")) if x)))
    return out[:2]


async def r_packages(get, email):
    d = json.loads(await get(f"https://r-universe.dev/api/search?q=maintainer:{_q(email)}&limit=3") or "{}")
    for r in d.get("results") or []:
        m = r.get("maintainer") or {}
        if _same(m.get("email"), email):
            return [account("R packages", f"https://r-universe.dev/search?q=maintainer:{_q(email)}", username=m.get("login"),
                            name=m.get("name"), note=_times(int(d.get("total") or 1), "package"))]
    return []


HYPERKITTY = ("lists.fedoraproject.org/archives", "mail.python.org/archives", "lists.opendev.org/archives",
              "lists.wikimedia.org/hyperkitty", "lists.centos.org/hyperkitty", "lists.ceph.io/hyperkitty",
              "lists.almalinux.org/hyperkitty")


async def project_lists(get, email):
    async def one(host):
        d = json.loads(await get(f"https://{host}/api/sender/{_q(email)}/emails/?format=json&limit=1") or "[]")
        for m in (d.get("results") or [] if isinstance(d, dict) else d):
            shown = str((m.get("sender") or {}).get("address") or "").replace(" (a) ", "@")
            if _same(shown, email):
                name = m.get("sender_name") or ""
                return [account(f"Mailing list ({host.split('/')[0]})", f"https://{host}/search?q=sender:{_q(email)}",
                                name="" if _same(name, email) else name, note="wrote on " + str(m.get("date") or "")[:10])]
        return []
    return await _each(HYPERKITTY, one)


async def apache_lists(get, email):
    base = f"https://lists.apache.org/api/stats.lua?list=*&domain=*&header_from={_q(email)}&d="
    d = json.loads(await get(base + "lte=240M&quick=true") or "{}")
    months = sorted(d.get("active_months") or {})
    if not d.get("hits") or not months:
        return []
    last = json.loads(await get(base + months[-1]) or "{}")
    code = hashlib.md5(email.encode(), usedforsecurity=False).hexdigest()    # the answer hides the address, not its code
    for p in last.get("participants") or []:
        if p.get("gravatar") == code:
            return [account("Apache mailing lists", f"https://lists.apache.org/list?*@*:lte=240M:from:{_q(email)}",
                            name=p.get("name"), note=f"{_times(int(d['hits']), 'mail')}, {months[0]} to {months[-1]}")]
    return []


async def debian_bugs(get, email):
    url = f"https://bugs.debian.org/cgi-bin/pkgreport.cgi?submitter={_q(email)}&archive=both"
    body = await get(url, accept="text/html") or ""
    names: Dict[str, int] = {}
    n = 0
    for who in re.findall(r'Reported by:\s*<a[^>]*>(.*?)</a>', body, re.S):
        text = html.unescape(re.sub(r"<[^>]+>", "", who)).strip()
        if email not in text.lower():
            continue
        n += 1
        name = re.sub(r'[\s"]*<?[^<>\s]+@[^<>\s]+>?\s*$', "", text).strip(' "')
        if name:
            names[name] = names.get(name, 0) + 1
    return [account("Debian bug reports", url, name=_most(names), note=_times(n, "report"))] if n else []


async def papers(get, email):
    d = json.loads(await get("https://www.ebi.ac.uk/europepmc/webservices/rest/search?query=" + _q(f'"{email}"')
                             + "&format=json&pageSize=10&resultType=core") or "{}")
    for p in (d.get("resultList") or {}).get("result") or []:
        # Only a paper whose own record prints the address counts, not a loose text match.
        if email not in json.dumps(p, ensure_ascii=False).lower():
            continue
        name = ""
        for a in (p.get("authorList") or {}).get("author") or []:
            if email in json.dumps(a, ensure_ascii=False).lower():
                name = " ".join(x for x in (a.get("firstName"), a.get("lastName")) if x) or a.get("fullName") or ""
                break
        title = re.sub(r"<[^>]+>", "", html.unescape(p.get("title") or "")).rstrip(".")
        return [account("Scientific papers", f"https://europepmc.org/article/{p.get('source')}/{p.get('id')}", name=name,
                        note=f"{title[:140]} ({p.get('pubYear')})")]
    return []


async def trials(get, email):
    q = " OR ".join(f'AREA[{k}ContactEMail]"{email}"' for k in ("Central", "Location"))
    d = json.loads(await get("https://clinicaltrials.gov/api/v2/studies?pageSize=1&query.term=" + _q(q)
                             + "&fields=NCTId,BriefTitle,CentralContactName,CentralContactEMail,LocationContactName,LocationContactEMail") or "{}")
    for s in d.get("studies") or []:
        p = s.get("protocolSection") or {}
        where = p.get("contactsLocationsModule") or {}
        people = list(where.get("centralContacts") or []) + [c for x in where.get("locations") or [] for c in x.get("contacts") or []]
        idm = p.get("identificationModule") or {}
        for c in people:
            if _same(c.get("email"), email):
                return [account("Clinical trials", f"https://clinicaltrials.gov/study/{idm.get('nctId')}", name=c.get("name"),
                                note="contact for: " + str(idm.get("briefTitle") or "")[:140])]
    return []


async def hacker_news(get, email):
    d = json.loads(await get("https://hn.algolia.com/api/v1/search?query=" + _q(f'"{email}"')
                             + "&advancedSyntax=true&typoTolerance=false&hitsPerPage=50") or "{}")
    exact = re.compile(r"(?<![\w.+-])" + re.escape(email) + r"(?![\w-]|\.\w)")
    writers: Dict[str, int] = {}
    n = 0
    for h in d.get("hits") or []:
        text = html.unescape(" ".join(str(h.get(k) or "") for k in ("comment_text", "story_text", "title", "url"))).lower()
        if exact.search(text) and h.get("author"):
            n += 1
            writers[h["author"]] = writers.get(h["author"], 0) + 1
    if not n:
        return []
    return [account("Hacker News", "https://hn.algolia.com/?query=" + _q(f'"{email}"') + "&type=all", username=_most(writers),
                    note=f"{_times(n, 'post')} with the address, most by this account")]


async def ietf(get, email):
    d = json.loads(await get(f"https://datatracker.ietf.org/api/v1/person/email/?address__iexact={_q(email)}&format=json") or "{}")
    for e in d.get("objects") or []:
        number = re.fullmatch(r"/api/v1/person/person/(\d+)/", str(e.get("person") or ""))
        if _same(e.get("address"), email) and number:
            p = json.loads(await get(f"https://datatracker.ietf.org{e['person']}?format=json") or "{}")
            return [account("IETF", f"https://datatracker.ietf.org/person/{_q(email)}", name=p.get("name"),
                            bio=re.sub(r"\s+", " ", p.get("biography") or "")[:300])]
    return []


async def bluesky_domain(get, email):
    """A Bluesky name can be a domain its owner proved to hold. It speaks for
    the domain, not for one mailbox there."""
    from helix_osint import email_intel
    domain = email.rpartition("@")[2]
    if email_intel.is_free(domain) or email_intel.is_throwaway(domain):
        return []
    d = json.loads(await get(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={_q(domain)}", none=(400, 404)) or "{}")
    if not _same(d.get("handle"), domain):
        return []
    return [account("Bluesky (the domain)", f"https://bsky.app/profile/{domain}", username=domain, name=d.get("displayName"),
                    bio=d.get("description"), avatar=d.get("avatar"), made=str(d.get("createdAt") or "")[:10])]


DOMAIN = "only the domain"
SOURCES = (   # name, what it is sent, who can write there, function
    ("Hex.pm", "the address", OWNER, hexpm),
    ("Code review sites", "the address", OWNER, gerrit),
    ("Bug trackers", "the address", OWNER, bugzilla),
    ("Internet Archive", "the address", OWNER, archive_uploads),
    ("Mailvelope keys", "the address", OWNER, mailvelope),
    ("Google Calendar", "the address", OWNER, google_calendar),
    ("CPAN", "the address", ANYONE, cpan),
    ("R packages", "the address", ANYONE, r_packages),
    ("Project mailing lists", "the address", ANYONE, project_lists),
    ("Apache mailing lists", "the address", ANYONE, apache_lists),
    ("Debian bug reports", "the address", ANYONE, debian_bugs),
    ("Scientific papers", "the address", ANYONE, papers),
    ("Clinical trials", "the address", ANYONE, trials),
    ("Hacker News", "the address", ANYONE, hacker_news),
    ("IETF", "the address", ANYONE, ietf),
    ("Bluesky", DOMAIN, ANYONE, bluesky_domain),
)

# Published addresses of teams, bots and test accounts, never of a person.
PROOF = {
    "Gravatar": "support@gravatar.com", "Libravatar": "dev@libravatar.org",
    "GitHub accounts": "noreply@github.com", "GitHub commits": "noreply@github.com",
    "ORCID": "prodorcidtestreport001@mailinator.com",
    "Launchpad": "launchpad-translations-coordinators@lists.launchpad.net",
    "OpenPGP keys (verified)": "support@keys.openpgp.org", "OpenPGP keys (open)": "security@debian.org",
    "Kernel mailing lists": "lkp@intel.com", "Hex.pm": "support@hex.pm",
    "Code review sites": "l10n-bot@translatewiki.net", "Bug trackers": "intermittent-bug-filer@mozilla.bugs",
    "Internet Archive": "info@archive.org", "Mailvelope keys": "support@mailvelope.com",
    "Google Calendar": "en.indian#holiday@group.v.calendar.google.com", "CPAN": "perl5-porters@perl.org",
    "R packages": "r-core@r-project.org", "Project mailing lists": "admin@fedoraproject.org",
    "Apache mailing lists": "security@apache.org", "Debian bug reports": "debian-qa@lists.debian.org",
    "Scientific papers": "info@cheungngomedical.com", "Clinical trials": "clinicaltrials.gov_inquiries@pfizer.com",
    "Hacker News": "hn@ycombinator.com", "IETF": "iana@iana.org", "Bluesky": "press@mozilla.org",
}


# Asked only when there is something to ask with

async def keybase(get, fingerprints) -> List[dict]:
    """Keybase accounts that proved they hold these PGP keys."""
    out = []
    for fp in fingerprints[:3]:
        d = json.loads(await get(f"https://keybase.io/_/api/1.0/user/lookup.json?key_fingerprint={fp.lower()}"
                                 "&fields=basics,profile,proofs_summary") or "{}")
        for u in d.get("them") or []:
            b, p = (u or {}).get("basics") or {}, (u or {}).get("profile") or {}
            if not b.get("username"):
                continue
            links = [x.get("service_url") for x in ((u.get("proofs_summary") or {}).get("all") or [])]
            out.append(account("Keybase", f"https://keybase.io/{b['username']}", username=b["username"], name=p.get("full_name"),
                               place=p.get("location"), bio=p.get("bio"), links=[x for x in links if str(x).startswith("http")][:12]))
    return out


# Addresses a site hands out itself, with the account's name or number in them
_ISSUED = (
    ("GitHub", re.compile(r"(?:(\d+)\+)?([a-z0-9-]+)@users\.noreply\.github\.com")),
    ("GitLab", re.compile(r"(\d+)-([\w.-]+)@users\.noreply\.gitlab\.com")),
    ("CPAN", re.compile(r"()([a-z][a-z0-9-]+)@cpan\.org")),
    ("SourceForge", re.compile(r"()([a-z0-9-]+)@users\.sourceforge\.net")),
)


def issued(email: str) -> tuple:
    """(site, number, name) for an address a site gave to an account."""
    for site, pattern in _ISSUED:
        m = pattern.fullmatch(email)
        if m:
            return site, m.group(1) or "", m.group(2)
    return ()


async def issued_account(get, email) -> List[dict]:
    site, number, name = issued(email)
    if site == "GitHub":
        try:
            d = json.loads(await get(f"https://api.github.com/users/{name}") or "{}")
            if number and str(d.get("id")) != number:     # renamed: the number stays with the account
                d = json.loads(await get(f"https://api.github.com/user/{number}") or "{}")
        except Stop:                                      # GitHub's limit: the address still names the account
            d = {"login": name}
        login = d.get("login")
        return [account("GitHub", f"https://github.com/{login}", username=login, name=d.get("name"), bio=d.get("bio"),
                        place=d.get("location"), avatar=d.get("avatar_url"), made=str(d.get("created_at") or "")[:10])] if login else []
    if site == "GitLab":
        listed = json.loads(await get(f"https://gitlab.com/api/v4/users?username={_q(name)}") or "[]")
        d = next((u for u in listed if str(u.get("id")) == number), {})
        return [account("GitLab", f"https://gitlab.com/{d['username']}", username=d["username"], name=d.get("name"),
                        avatar=d.get("avatar_url"))] if d.get("username") else []
    if site == "CPAN":
        d = json.loads(await get(f"https://fastapi.metacpan.org/v1/author/{name.upper()}") or "{}")
        return [account("CPAN", f"https://metacpan.org/author/{d['pauseid']}", username=d["pauseid"].lower(), name=d.get("name"),
                        place=", ".join(x for x in (d.get("city"), d.get("country")) if x))] if d.get("pauseid") else []
    d = json.loads(await get(f"https://sourceforge.net/rest/u/{name}/profile") or "{}")
    return [account("SourceForge", f"https://sourceforge.net/u/{name}/profile/", username=name, name=d.get("name"),
                    made=str(d.get("joined") or "")[:10])] if d.get("username") else []
