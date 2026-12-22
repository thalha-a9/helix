"""
Helix: more than one username.

  batch()     --input-file, or several names on the command line: one line per
              name and one file with everything.
  compare()   --compare A B: do two usernames belong to one person? Every
              account of one is compared with every account of the other.
  variants()  --variants N: the N most likely spellings of a username, and
              which of them lead to accounts tied to the original's.

All three ask the best-known sites only, unless told otherwise: the question
is about people, and a few hundred sites answer it in under a minute a name.
"""

import csv
import json
import os
import re
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Callable, Dict, List, Optional

from helix_osint import api, health, leftout, people, rarity, sources
from helix_osint.checker import validate_email, validate_username

SCHEMA = "helix.many.v1"
MAX_NAMES = 200


def read_names(path: str) -> List[str]:
    """One name per line; blank lines and lines starting with # are skipped."""
    with open(path, encoding="utf-8-sig") as f:
        names = [line.split("#", 1)[0].strip().lstrip("@") for line in f]
    names = list(dict.fromkeys(n for n in names if n))
    if not names:
        raise ValueError(f"{path} holds no names")
    if len(names) > MAX_NAMES:
        raise ValueError(f"{path} holds {len(names)} names; {MAX_NAMES} at most in one run")
    return names


async def site_map(flags: Dict[str, bool], quick: bool, nsfw: bool = False) -> Dict[str, dict]:
    pm = await sources.load(nsfw=nsfw, **flags)
    if any(flags.values()):
        await leftout.refresh()
        await health.refresh_switched_off()
    pm, _ = health.apply_switched_off(pm, health.load_switched_off())
    return sources.well_known(pm) if quick else sources.best_first(pm)


async def batch(names: List[str], platforms: Dict[str, dict], purpose: str = "", scan=None,
                on_done: Optional[Callable[[dict], None]] = None, directories: bool = True) -> List[dict]:
    """[{"name", "status", "accounts", "people", "report"}], in order. A name
    that cannot be scanned says why and the rest go on."""
    scan = scan or api.scan
    rows = []
    for name in names:
        row = {"name": name, "status": "ok", "accounts": 0, "groups": 0, "largest": "", "report": None}
        is_mail = "@" in name
        ok, why = (validate_email if is_mail else validate_username)(name)
        if not ok:
            row["status"] = why
        else:
            try:
                if is_mail:
                    rep = await api.scan_email(name, purpose=purpose, refresh=False, directories=directories)
                else:
                    rep = await scan(name, platforms=platforms, purpose=purpose)
                row["report"] = rep
                row["accounts"] = len(rep["accounts"])
                groups = [p for p in (rep.get("people") or {}).get("people", []) if len(p["accounts"]) > 1]
                row["groups"] = len(groups)
                if groups:
                    row["largest"] = f"{people.headline(groups[0])} ({len(groups[0]['accounts'])} accounts)"
                if not rep["summary"]["answered"]:
                    row["status"] = "no site answered"
            except api.LeftOut:
                row["status"] = "on the left-out list: not looked up"
        rows.append(row)
        if on_done:
            on_done(row)
    return rows


def save_batch(rows: List[dict], out_dir: str) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    jpath, cpath = (os.path.join(out_dir, f"names_{stamp}.{x}") for x in ("json", "csv"))
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump({"schema": SCHEMA, "names": [
            {**{k: v for k, v in r.items() if k != "report"},
             "found": [{"platform": a["platform"], "url": a["url"], "confidence": a.get("identity_confidence") or "LOW",
                        "evidence": a.get("evidence") or []} for a in (r["report"] or {}).get("accounts", [])],
             "people": ((r["report"] or {}).get("people") or {}).get("people", [])} for r in rows]},
                  f, indent=2, ensure_ascii=False)
    with open(cpath, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["name", "status", "platform", "url", "confidence", "evidence"])
        for r in rows:
            found = (r["report"] or {}).get("accounts", [])
            for a in found:
                w.writerow([_cell(x) for x in (r["name"], r["status"], a["platform"], a["url"],
                                               a.get("identity_confidence") or "LOW", "; ".join(a.get("evidence") or []))])
            if not found:
                w.writerow([_cell(r["name"]), _cell(r["status"]), "", "", "", ""])
    return {"json": jpath, "csv": cpath}


def _cell(text) -> str:
    """A spreadsheet must not run text from a site as a formula."""
    text = str(text)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


# Two names

def _bare(name: str) -> str:
    return re.sub(r"[\W_]+", "", name.lower())


def names_say(a: str, b: str) -> str:
    """What the two spellings say on their own: support, never proof."""
    x, y = sorted((_bare(a), _bare(b)), key=len)
    shared = x if x and x in y else ""
    if x == y:
        how = "differ only in dots, dashes or capitals"
    else:
        if len(x) >= 4 and x in y:
            how = f"share '{x}'"
        elif SequenceMatcher(None, x, y).ratio() >= 0.8:
            how = "are nearly the same"
        else:
            return "The two names have nothing in common."
    if not shared:
        return f"The names {how}."
    return f"The names {how}, and the shared part is {rarity.level(shared)}."


def cross(a: dict, b: dict, purposeful: int = 40) -> dict:
    """Two scan reports -> {"verdict", "ties", "against", "names"}."""
    ua, ub = a["username"], b["username"]
    ties, against = [], []
    for x in a["accounts"]:
        for y in b["accounts"]:
            if x.get("url") and x.get("url") == y.get("url"):
                continue
            c = people.compare(dict(x, platform=f"{x['platform']} ({ua})"), dict(y, platform=f"{y['platform']} ({ub})"),
                               ua, rarity.COMMON, {}, other_username=ub)
            row = {"a": x["platform"], "b": y["platform"], "a_url": x["url"], "b_url": y["url"], **c}
            if c["points"] >= people.TIE - 1 and c["agrees"]:
                ties.append(row)
            elif c["differs"]:
                against.append(row)
    ties.sort(key=lambda t: -t["points"])
    best = ties[0]["points"] if ties else 0
    verdict = (people.PROBABLY if best >= 4 else people.MAYBE if best >= people.TIE - 1 else "nothing ties them")
    return {"schema": SCHEMA, "a": ua, "b": ub, "verdict": verdict, "names": names_say(ua, ub),
            "ties": ties[:purposeful], "against": against[:purposeful],
            "accounts": {ua: len(a["accounts"]), ub: len(b["accounts"])}}


async def compare(a: str, b: str, platforms: Dict[str, dict], purpose: str = "", scan=None) -> dict:
    scan = scan or api.scan
    ra = await scan(a, platforms=platforms, purpose=purpose)
    rb = await scan(b, platforms=platforms, purpose=purpose)
    return cross(ra, rb)


# Likely spellings

def ranked_variants(username: str, n: int = 5) -> List[str]:
    """The likeliest other spellings first: separators moved or dropped, a
    trailing underscore, a number dropped, then the rest by closeness."""
    from helix_osint.permutations import generate_permutations
    u = username.lower()
    parts = [p for p in re.split(r"[._-]+", u) if p]
    first: List[str] = []
    if len(parts) > 1:
        first += [sep.join(parts) for sep in ("", "_", ".", "-")]
    first += [u + "_", "_" + u, re.sub(r"\d+$", "", u).rstrip("._-"), u + "1", "the" + _bare(u), "real" + _bare(u)]
    rest = sorted(generate_permutations(u), key=lambda v: -SequenceMatcher(None, u, v.lower()).ratio())
    out = []
    for v in first + rest:
        if v and v.lower() != u and v not in out and validate_username(v)[0] and len(v) > 2:
            out.append(v)
    return out[:n]


async def variants(username: str, n: int, platforms: Dict[str, dict], purpose: str = "", scan=None,
                   on_done: Optional[Callable[[dict], None]] = None) -> dict:
    scan = scan or api.scan
    main = await scan(username, platforms=platforms, purpose=purpose)
    rows = []
    for v in ranked_variants(username, n):
        try:
            c = cross(main, await scan(v, platforms=platforms, purpose=purpose))
        except api.LeftOut:
            continue
        rows.append(c)
        if on_done:
            on_done(c)
    return {"schema": SCHEMA, "username": username, "accounts": len(main["accounts"]), "variants": rows}
