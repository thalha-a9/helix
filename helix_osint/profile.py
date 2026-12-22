"""
Helix: what a profile page says about its owner.

A scan already holds the page behind every account it found. This module
reads it: name, bio, picture, place, links, when the account was made, a
public email address, and the code of a Gravatar picture. Nothing here asks
the network except read_site_samples(), below.

Two rules keep the site's own words out:

  whose  In JSON (an API answer, JSON-LD, data embedded in the page) only the
         object that names this user is read: {"username": "jane", "name":
         "Jane Roe"} is about Jane, {"badge": {"name": "First Post"}} is not.
  site   The same page of the site's public test account is read too. A value
         both pages share, once each name is taken out, is the site talking
         ("Follow @ on Example", the default picture), so it is dropped, and
         so is the ending two titles share (" | Example").

A profile says what its owner typed. A name on it is a claim, not a fact.
"""

import asyncio
import html as _html
import json
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlsplit

FIELDS = ("name", "bio", "avatar", "place", "made", "email", "code")
MAX_LINKS = 12
_MAX_TEXT = 600

# Keys that say whose object this is, and keys worth reading from it.
_WHO = ("username", "login", "user_name", "userName", "handle", "screen_name", "screenName", "slug",
        "nick", "nickname", "preferredUsername", "acct", "uniqueId", "alternateName", "name", "id",
        "displayName", "user", "username_lower", "vanity", "permalink", "profile_name")
_KEYS = {
    "name": ("full_name", "fullName", "fullname", "real_name", "realName", "realname", "display_name",
             "displayName", "displayname", "global_name", "name", "nickname", "title"),
    "bio": ("bio", "biography", "about", "about_me", "aboutMe", "bio_raw", "description", "summary",
            "headline", "tagline", "note", "signature", "intro", "status_text"),
    "avatar": ("avatar_url", "avatarUrl", "avatarURL", "avatar", "avatar_static", "profile_image_url",
               "profile_image", "profileImage", "profilePicture", "profile_picture", "picture", "photo",
               "image", "avatar_template", "thumbnail_url", "pfp"),
    "place": ("location", "place", "city", "hometown", "homeLocation", "country", "country_name"),
    "made": ("created_at", "createdAt", "created", "date_joined", "joined_at", "joined", "registered_at",
             "registeredAt", "registration_date", "member_since", "memberSince", "signup_date",
             "date_created", "dateCreated", "create_time", "created_utc", "createDate"),
    "email": ("email", "public_email", "publicEmail"),
    "links": ("website", "website_url", "websiteUrl", "blog", "homepage", "home_page", "url", "web", "site",
              "sameAs", "links", "social_links", "socialLinks", "external_url", "externalUrl", "urls"),
}
_SITE_HANDLES = {"twitter_username": "https://x.com/", "twitter": "https://x.com/",
                 "github": "https://github.com/", "github_username": "https://github.com/",
                 "instagram": "https://instagram.com/", "telegram": "https://t.me/",
                 "youtube": "https://youtube.com/@", "twitch": "https://twitch.tv/"}

_CODE = re.compile(r"(?:gravatar\.[a-z.]{2,6}|libravatar\.org)/avatar/([0-9a-f]{64}|[0-9a-f]{32})(?![0-9a-f])", re.I)
_EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?![\w-])")
_URL = re.compile(r"https?://[^\s\"'<>()\[\]{}|\\^`]{4,300}", re.I)
_DEFAULT_PICTURE = re.compile(r"default|placeholder|no[-_]?avatar|no[-_]?image|blank|anonymous|silhouette|"
                              r"/logo|favicon|og[-_]?image|social[-_]?card|share[-_]?image|opengraph|"
                              r"identicon|gravatar-default|unknown|missing|[-_]logo|avatar[-_]guest|/def/", re.I)
# Pictures a site draws from the first letter of the name, the same on every
# site with that software and that letter.
DRAWN_PICTURE = re.compile(r"letter[-_]?avatar|/letters?/|/avatars/[a-z]/|/avatar-[a-z]-|ui-avatars\.com|robohash\.org|"
                           r"dicebear\.|boringavatars|initials", re.I)
# Codes of no address at all, which some sites use for a missing one.
_NOBODY = {"d41d8cd98f00b204e9800998ecf8427e", "0" * 32, "0" * 64,
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "00000000000000000000000000000001"}
_PHRASE = {"just", "another", "the", "for", "and", "your", "with", "from", "this", "is", "are", "my", "to", "in",
           "you", "not", "no", "all", "new", "free", "online", "about", "get", "how", "what"}
_CSS = re.compile(r"@font-face|\{[^}]*:[^}]*;|function\s*\(")
_ASSET = re.compile(r"\.(?:png|jpe?g|gif|webp|svg|css|js|woff2?|ttf|ico|mp[34])(?:\?|$)", re.I)
_EMPTY = {"", "-", "--", "n/a", "none", "null", "undefined", "unknown", "not set", "false", "true", "0",
          "private", "hidden", "anonymous", "deleted", "no bio", "user"}


# Reading HTML

class _Page(HTMLParser):
    """The parts of a page that can describe its owner."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta: Dict[str, str] = {}
        self.title = ""
        self.scripts: List[str] = []
        self.me: List[str] = []
        self.props: Dict[str, List[str]] = {}
        self._into: Optional[list] = None
        self._tag = ""
        self._depth = 0

    def _prop(self, key, value):
        value = " ".join(str(value or "").split())
        if value:
            self.props.setdefault(key, []).append(value[:_MAX_TEXT])

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if self._into is not None and tag == self._tag:
            self._depth += 1
        if tag == "meta":
            key = (a.get("property") or a.get("name") or "").lower()
            if key and a.get("content") and key not in self.meta:
                self.meta[key] = a["content"].strip()
        rel = a.get("rel", "").lower().split()
        if tag in ("a", "link") and "me" in rel and a.get("href"):
            self.me.append(a["href"])
        prop = a.get("itemprop", "").lower()
        classes = a.get("class", "").split()
        key = None
        if prop in ("name", "givenname", "description", "image", "url", "sameas", "homelocation",
                    "alternatename", "additionalname"):
            key = prop
        elif "p-name" in classes or "fn" in classes:
            key = "name"
        elif "p-note" in classes:
            key = "description"
        elif "p-locality" in classes or "p-adr" in classes or "p-label" in classes:
            key = "homelocation"
        elif "u-photo" in classes:
            key = "image"
        elif "u-url" in classes:
            key = "sameas"
        if key:
            direct = a.get("content") or a.get("href") or a.get("src")
            if key in ("image", "url", "sameas") or a.get("content"):
                self._prop(key, direct)
            elif self._into is None:
                self._open(tag, lambda t, k=key: self._prop(k, t))
        if tag == "title" and not self.title and self._into is None:
            self._open(tag, self._set_title)
        elif tag == "script" and "json" in a.get("type", "").lower() and self._into is None:
            self._open(tag, self.scripts.append)

    def _set_title(self, text):
        self.title = " ".join(text.split())[:300]

    def _open(self, tag, done):
        self._into, self._tag, self._depth, self._done = [], tag, 1, done

    def handle_data(self, data):
        if self._into is not None and (self._tag == "script" or len(self._into) < 60):
            self._into.append(data)

    def handle_endtag(self, tag):
        if self._into is None or tag != self._tag:
            return
        self._depth -= 1
        if self._depth <= 0:
            text, self._into = "".join(self._into), None
            self._done(text)


# Reading JSON

def _same_name(value, username: str) -> bool:
    return isinstance(value, str) and value.strip().lstrip("@").lower() == username.lower()


def _objects(data, depth: int = 0):
    if depth > 9:
        return
    if isinstance(data, dict):
        yield data
        for v in data.values():
            if isinstance(v, (dict, list)):
                yield from _objects(v, depth + 1)
    elif isinstance(data, list):
        for v in data[:60]:
            if isinstance(v, (dict, list)):
                yield from _objects(v, depth + 1)


def _owner_objects(data, username: str) -> List[dict]:
    """The objects about this user, the one that says most about them first."""
    found = []
    for o in _objects(data):
        if any(_same_name(o.get(k), username) for k in _WHO):
            useful = sum(1 for keys in _KEYS.values() for k in keys if o.get(k))
            found.append((useful, o))
        elif str(o.get("@type", "")).lower() in ("person", "profilepage") and o.get("name"):
            found.append((2, o))
    found.sort(key=lambda t: -t[0])
    out = []
    for useful, o in found[:4]:
        out.append(o)
        for k in ("profile", "user", "attributes", "mainEntity", "bio", "details", "info", "legacy", "person"):
            if isinstance(o.get(k), dict):
                out.append(o[k])
    return out


def _text(value) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, dict):
        for k in ("name", "text", "raw", "value", "url", "contentUrl", "href"):
            if isinstance(value.get(k), str):
                return _text(value[k])
        return ""
    if isinstance(value, list):
        return _text(value[0]) if value else ""
    text = str(value)
    if "<" in text:
        text = re.sub(r"<(?:br|/p|/div)[^>]*>", " ", text, flags=re.I)
        text = re.sub(r"<[^>]{0,400}>", "", text)
    return " ".join(_html.unescape(text).split())[:_MAX_TEXT]


def _links_in(value) -> List[str]:
    out = []
    for v in value if isinstance(value, list) else [value]:
        if isinstance(v, dict):
            v = v.get("url") or v.get("href") or v.get("value") or v.get("link")
        if isinstance(v, str) and v.strip():
            v = v.strip()
            if re.match(r"^https?://", v, re.I):
                out.append(v)
            elif re.fullmatch(r"(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,12}(?:/\S*)?", v, re.I):
                out.append("https://" + v)
    return out


def read_date(value) -> str:
    """An account's creation date as YYYY-MM-DD, "" when it is not one."""
    from helix_osint.timeline import from_iso, from_text, from_unix
    date = from_iso(value) or from_text(value)
    if not date and re.fullmatch(r"\d{9,13}(?:\.\d+)?", str(value)):
        date = from_unix(value)
    if not date:
        return ""
    # No web site had accounts before 1994, and none is made tomorrow.
    return date if "1994-01-01" <= date <= datetime.now(timezone.utc).strftime("%Y-%m-%d") else ""


# One page

def _join(base: str, link: str) -> str:
    """The full address, or "" when either part is not an address at all."""
    try:
        return urljoin(base, link)
    except ValueError:
        return ""


def _hostname(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def read_page(text: str, username: str, url: str = "") -> Dict[str, List[str]]:
    """Every value the page gives for each field, best source first. Raw: what
    is the site's own is taken out later by own_values()."""
    out: Dict[str, List[str]] = {k: [] for k in FIELDS}
    out["links"], out["title"], out["blurb"] = [], [], []

    def add(field, value):
        value = _text(value)
        if value and value not in out[field]:
            out[field].append(value)

    def from_json(data):
        for o in _owner_objects(data, username):
            for field in ("name", "bio", "avatar", "place", "email"):
                for key in _KEYS[field]:
                    if key in o:
                        add(field, o[key])
            for key in _KEYS["made"]:
                if o.get(key):
                    date = read_date(o[key])
                    if date:
                        add("made", date)
            for key in _KEYS["links"]:
                if o.get(key):
                    out["links"] += _links_in(o[key])
            for key, base in _SITE_HANDLES.items():
                h = o.get(key)
                if isinstance(h, str) and re.fullmatch(r"@?[A-Za-z0-9_.-]{2,40}", h.strip()):
                    out["links"].append(base + h.strip().lstrip("@"))

    body = (text or "").lstrip("\ufeff \t\r\n")
    if body[:1] in ("{", "["):
        try:
            from_json(json.loads(body))
        except (ValueError, RecursionError):
            pass
    elif "<" in body[:2000]:
        page = _Page()
        try:
            page.feed(body)
        except Exception:                     # broken markup: keep what was read
            pass
        for script in page.scripts:
            try:
                from_json(json.loads(script))
            except (ValueError, RecursionError):
                continue
        for field, keys in (("name", ("name",)), ("bio", ("description",)), ("avatar", ("image",)),
                            ("place", ("homelocation",))):
            for key in keys:
                for v in page.props.get(key, [])[:3]:
                    add(field, v)
        for v in page.props.get("sameas", []) + page.me:
            out["links"].append(_join(url or "https://x.invalid/", v))
        for key in ("og:title", "twitter:title"):
            add("title", page.meta.get(key))
        add("title", page.title)
        for key in ("og:description", "twitter:description", "description"):
            add("blurb", page.meta.get(key))
        for key in ("og:image", "og:image:url", "twitter:image", "twitter:image:src"):
            add("avatar", page.meta.get(key))
    codes = []
    for c in _CODE.findall(body):
        if c.lower() not in codes and c.lower() not in _NOBODY:
            codes.append(c.lower())
    out["code"] = codes[:40]
    out["avatar"] = [x for x in (_join(url, a) if url else a for a in out["avatar"]) if x]
    out["blurb"] = [b for b in out["blurb"] if b not in out["bio"]]
    return out


# Taking the site out

def _shape(value: str, username: str) -> str:
    """A value with the user's name taken out: equal shapes on two accounts'
    pages are the site's template."""
    v = " ".join(value.lower().split())
    if username:
        v = v.replace(username.lower(), "@")
    return re.sub(r"\d+", "0", v)


def _strip_shared_ending(title: str, other: str) -> str:
    """'Jane Roe | Example' with 'Bob | Example' -> 'Jane Roe'."""
    n = 0
    while n < min(len(title), len(other)) and title[-1 - n].lower() == other[-1 - n].lower():
        n += 1
    tail = title[len(title) - n:]
    m = re.search(r"[|\-\u2013\u2014\u00b7\u2022:(,\u00bb]|\s(?:on|at|by|is)\s|'s\s", tail)
    if m:
        title = title[: len(title) - n + m.start()]
    k = 0
    while k < min(len(title), len(other)) and title[k].lower() == other[k].lower():
        k += 1
    head = title[:k]
    cut = max((head.rfind(c) for c in "|:\u00bb\u00b7-"), default=-1)
    if cut >= 0:
        title = title[cut + 1:]
    for lead in ("profile of ", "user ", "member "):
        if head.lower().startswith(lead) and title.lower().startswith(lead):
            title = title[len(lead):]
    return title.strip(" \t|-:\u2013\u2014\u00b7\u2022\u00bb'\"(,")


_TITLE_PART = re.compile(r"\s+[|\-\u2013\u2014\u00b7\u2022\u00bb:]+\s+|\s*[|\u00b7\u2022\u00bb]\s*|"
                         r"\s*\(@?[^)]{0,60}\)|\s+(?=\u2019s |'s )")
_SITE_WORDS = {"profile", "profil", "perfil", "user", "users", "member", "account", "page", "home", "official",
               "channel", "blog", "forum", "forums", "posts", "photos", "videos", "stream", "about", "overview",
               "login", "sign", "error", "followers", "following", "activity", "community", "welcome"}


_LED = re.compile(r"^(?:presentations|collections|posts|photos|videos|articles|stories|projects|designs|works|tracks)\s+"
                  r"(?:(?:by|of|from)\s+)?(?=\S+\s+\S)|^support\s+(?=\S)", re.I)


def _is_place(v: str) -> bool:
    """"Orléans, France" is where someone lives, not who they are."""
    from helix_osint.location import resolve_countries
    return "," in v and bool(resolve_countries(v.rsplit(",", 1)[1]))


def clean_name(value: str, username: str, platform: str = "") -> str:
    """A display name worth showing, "" when it is the username again, the
    site's name, or not a name at all."""
    v = " ".join(str(value or "").split()).strip(" @.,|-")
    v = re.sub(r"\s+(?:aka|a\.k\.a\.|alias)\s+\S+$", "", v, flags=re.I)
    v = _LED.sub("", v)                    # "Presentations by Jane Roe"
    if (not v or len(v) > 60 or v.lower() in _EMPTY or "http" in v.lower() or "@" in v
            or len(re.findall(r"\d", v)) > 3 or sum(c.isalpha() or c.isspace() for c in v) < 0.6 * len(v)
            or _is_place(v) or re.search(r"[&!?{}<>=]", v)):
        return ""
    flat = re.sub(r"[\W_]+", "", v.lower())
    if not flat or flat == re.sub(r"[\W_]+", "", username.lower()) or flat.isdigit():
        return ""
    plat = re.sub(r"[\W_]+", "", platform.lower())
    if plat and len(flat) > 2 and (flat in plat or plat in flat):
        return ""
    words = [w.lower() for w in re.findall(r"[^\W\d_]+", v)]
    if not words or len(words) > 6 or any(w in _SITE_WORDS or w in _PHRASE for w in words):
        return ""
    return v


def _name_from_title(title: str, other: str, username: str, platform: str) -> str:
    t = _strip_shared_ending(title, other) if other else title
    said = {w.lower() for w in re.findall(r"[^\W\d_]+", other)}

    def theirs(name):
        """Every word but the username is also in the other account's title."""
        words = {w.lower() for w in re.findall(r"[^\W\d_]+", name)} - {username.lower()}
        return not words or words <= said

    m = re.search(r"\(([^()@]{2,40})\)", t)                       # "torvalds (Hemant)"
    for part in (_TITLE_PART.split(t) or []) + ([m.group(1)] if m and other else []):
        name = clean_name(part, username, platform)
        if not name or theirs(name):
            continue
        if username.lower() in name.lower() and not re.fullmatch(
                r"(?:[A-Z\u00c0-\u00dd][^\W\d_'.-]*[ ]?){2,3}", name):
            continue                       # "jane's items", but "Jane Roe" for roe is a name
        # Without a second page to compare with, only a full name is trusted.
        if other or (2 <= len(name.split()) <= 4 and all(w[0].isupper() for w in name.split())
                     and "," not in name):
            return name
    return ""


def own_values(raw: Dict[str, List[str]], username: str, platform: str = "", url: str = "",
               sample: Optional[Dict[str, List[str]]] = None, sample_user: str = "") -> dict:
    """
    What the page says about its owner, one value per field: {"name", "bio",
    "avatar", "place", "made", "email", "code", "links", "compared"}. Only
    fields with a value are present. `sample` is the site's test account,
    read the same way; `compared` says whether there was one.
    """
    sample = sample or {}
    compared = any(sample.values())
    host = _hostname(url)
    brand = (host.split(".")[-2:-1] or [""])[0]

    def site_says(field, value):
        shapes = {_shape(v, sample_user) for v in sample.get(field, [])}
        return _shape(value, username) in shapes

    out: dict = {"compared": compared}
    for v in raw.get("name", []):
        name = clean_name(v, username, platform)
        if name and not site_says("name", v):
            out["name"] = name
            break
    if "name" not in out:
        others = sample.get("title", []) or [""]
        for i, t in enumerate(raw.get("title", [])):
            other = others[min(i, len(others) - 1)]
            if other and _shape(t, username) == _shape(other, sample_user):
                continue
            name = _name_from_title(t, other, username, platform)
            if name:
                out["name"] = name
                break
    for v in raw.get("bio", []):
        flat = v.lower().strip(" .")
        # One or two words in a "description" are a forum rank, not a bio.
        if len(v.split()) >= 3 and flat not in _EMPTY and not _CSS.search(v) and not site_says("bio", v):
            out["bio"] = v[:400]
            break
    if "bio" not in out and compared:
        # The page's description is the site's sentence about the person: used
        # only when most of it is new against the test account's.
        for v in raw.get("blurb", []):
            words = set(re.findall(r"[^\W\d_]{3,}", _shape(v, username)))
            theirs = set(re.findall(r"[^\W\d_]{3,}", " ".join(_shape(b, sample_user) for b in sample.get("blurb", []))))
            new = words - theirs - set(re.findall(r"[^\W\d_]{3,}", out.get("name", "").lower()))
            names_site = len(brand) > 3 and brand in re.sub(r"[\W_]+", "", v.lower())
            if username.lower() in v.lower() or names_site:
                continue                   # the site introducing its user
            if theirs and len(new) >= 4 and len(new) >= 0.6 * len(words) and not _CSS.search(v):
                out["bio"] = v[:400]
                break
    for v in raw.get("avatar", []):
        if (v.startswith("http") and not _DEFAULT_PICTURE.search(v) and not DRAWN_PICTURE.search(v)
                and v not in sample.get("avatar", [])):
            out["avatar"] = v[:500]
            break
    for v in raw.get("place", []):
        if 2 <= len(v) <= 80 and v.lower() not in _EMPTY and not v.isdigit() and "://" not in v:
            out["place"] = v
            break
    for v in raw.get("made", []):
        if v not in sample.get("made", []):
            out["made"] = v
            break
    for v in raw.get("email", []):
        m = _EMAIL.fullmatch(v)
        if m and "noreply" not in v.lower() and "no-reply" not in v.lower() and v not in sample.get("email", []):
            out["email"] = v.lower()
            break
    code = _owner_code(raw, sample)
    if code:
        out["code"] = code
    links = _own_links(raw.get("links", []) + _URL.findall(out.get("bio", "")), sample.get("links", []), host,
                       "" if compared else platform)
    if links:
        out["links"] = links
    return out


def _owner_code(raw, sample) -> str:
    """The Gravatar code of the owner's picture: the one in their picture
    field, else the only one on the page the test account's page lacks (a
    page with several shows other people too)."""
    for a in raw.get("avatar", []):
        m = _CODE.search(a)
        if m and m.group(1).lower() not in _NOBODY and m.group(1).lower() not in sample.get("code", []):
            return m.group(1).lower()
    left = [c for c in raw.get("code", []) if c not in sample.get("code", [])]
    return left[0] if len(left) == 1 else ""


def _own_links(links: Iterable[str], theirs: Iterable[str], host: str, platform: str = "") -> List[str]:
    """The owner's links: not the site's own addresses, files, or what the
    test account's page links to as well. With no such page (`platform` is
    given then) a link that names the site is the site's own profile."""
    base = ".".join(host.split(".")[-2:])
    brand = base.split(".")[0]
    plat = re.sub(r"[\W_]+", "", platform.lower())
    skip = {t.rstrip("/").lower() for t in theirs}
    out: List[str] = []
    for link in links:
        link = link.strip().rstrip(".,;)")
        try:
            parts = urlsplit(link)
        except ValueError:
            continue
        h = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or "." not in h or h.endswith(".invalid"):
            continue
        if base and (h == base or h.endswith("." + base) or (len(brand) > 3 and h.split(".")[-2] == brand)):
            continue
        if _ASSET.search(parts.path) or (len(plat) > 3 and plat in re.sub(r"[\W_]+", "", link.lower())):
            continue
        if link.rstrip("/").lower() in skip or link in out:
            continue
        out.append(link[:300])
        if len(out) >= MAX_LINKS:
            break
    return out


# The site's test account

def sample_account(pdef: dict, username: str) -> str:
    """The public test account a database lists for this site, "" when there
    is none or it is the person searched."""
    for d in [pdef] + list(pdef.get("alternates") or []):
        k = d.get("known")
        if isinstance(k, str) and k and k.lower() != username.lower():
            return k
    return ""


async def read_site_samples(found: List[dict], plat_map: Dict[str, dict], username: str,
                            concurrency: int = 60) -> Dict[str, dict]:
    """{platform: {"user", "raw"}}: the same page of each site's test account,
    one request per found account."""
    from helix_osint import netconfig
    from helix_osint.checker import check_platform
    sem = asyncio.Semaphore(concurrency)
    out: Dict[str, dict] = {}
    todo = [(r["platform"], plat_map.get(r["platform"]) or {}) for r in found]
    todo = [(n, p, sample_account(p, username)) for n, p in todo]

    async def one(session, name, pdef, user):
        r = await check_platform(session, name, pdef, user, sem, fast=True)
        if r.get("_profile_raw"):
            out[name] = {"user": user, "raw": r["_profile_raw"]}

    connector = netconfig.build_connector(limit=concurrency, force_close=True)
    async with netconfig.new_session(connector=connector) as session:
        await asyncio.gather(*(one(session, n, p, u) for n, p, u in todo if u))
    return out


def attach(found: List[dict], username: str, samples: Optional[Dict[str, dict]] = None) -> int:
    """Put `profile` on each found account from what its page said, and fill
    the older fields other modules read. Returns how many say something."""
    samples = samples or {}
    said = 0
    for r in found:
        raw = r.pop("_profile_raw", None)
        if not raw:
            continue
        s = samples.get(r["platform"]) or {}
        p = own_values(raw, username, r["platform"], r.get("final_url") or r.get("url", ""),
                       s.get("raw"), s.get("user", ""))
        r["profile"] = p
        said += any(k in p for k in FIELDS + ("links",))
        if p.get("avatar"):
            r["avatar_url"] = p["avatar"]
        elif p.get("compared"):
            r.pop("avatar_url", None)            # the site's own picture
        if p.get("made") and not r.get("account_made"):
            r["account_made"] = p["made"]
        if p.get("compared") or p.get("bio"):
            r["declared_bio"] = p.get("bio", "")
    return said


def short(p: dict) -> str:
    """'Jane Roe, Bengaluru, since 2014' for one line on a screen."""
    parts = [p.get("name", ""), p.get("place", ""), f"since {p['made'][:4]}" if p.get("made") else ""]
    return ", ".join(x for x in parts if x)


async def complete(results: List[dict], plat_map: Dict[str, dict], username: str,
                   compare: bool = True) -> int:
    """Read the site samples and put `profile` on every found account.
    compare=False makes no request: values are then only kept where the page
    itself shows they are the owner's."""
    found = [r for r in results if r.get("found") and r.get("_profile_raw")]
    samples = await read_site_samples(found, plat_map, username) if compare and found else {}
    said = attach(found, username, samples)
    for r in results:
        r.pop("_profile_raw", None)
    return said
