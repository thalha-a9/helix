"""
Helix: what agrees and what disagrees between the accounts found.

The identity grade (helix_osint.confidence) counts the signals that tie an
account to the others. This table looks at every pair of found accounts
and lists both sides:

  agrees     same picture (perceptual hash, --phash)
             one profile links to the other (a declared link)
             same name stated on both profiles
             same country stated on both profiles
  disagrees  different names stated on the two profiles
             no country in common, where both state one
             clearly different pictures (where both were hashed; weak, since
             people use different pictures on different sites)

and gives each pair a plain verdict:

  tied                        signals agree and none disagree
  probably different people   names or countries disagree and nothing agrees
  mixed: check by hand        both
  one weak difference         only the pictures differ

The same username on two sites is often two people. A pair with no signal
either way is left out: the username alone says nothing about it.
Nothing here asks the network: it reads what the scan already has.
"""

from itertools import combinations
from typing import Dict, Iterable, List, Optional

from helix_osint.confidence import _avatar_partners, _cross_links

SCHEMA = "helix.agreement.v1"
TIED = "tied"
DIFFERENT = "probably different people"
MIXED = "mixed: check by hand"
WEAK = "one weak difference"

DIFFERENT_PICTURE = 24       # perceptual-hash distance: clearly not the same picture
MAX_PAIRS = 300              # pairs kept in the report, the most telling first


def _picture_distance(a: str, b: str) -> Optional[int]:
    try:
        import imagehash
        return int(imagehash.hex_to_hash(a) - imagehash.hex_to_hash(b))
    except Exception:
        return None


def pairs(found: List[dict], username: str, names: Dict[str, str],
          phash_matches: Iterable[dict] = (), hashes: Optional[Dict[str, str]] = None) -> dict:
    """
    found: confirmed accounts. names: {platform: name stated on it}
    (helix_osint.subject.names_on_profiles, turned round). hashes:
    {platform: picture hash} from --phash. Returns the table:
    {"schema", "pairs": [...], "per_account": {platform: {"tied", "different"}}}.
    """
    found = [r for r in found if r.get("found")]
    links = _cross_links(found, username)
    same_picture = _avatar_partners(phash_matches)
    hashes = hashes or {}
    counts = {}
    for h in hashes.values():
        counts[h] = counts.get(h, 0) + 1
    out = []
    for a, b in combinations(found, 2):
        pa, pb = a["platform"], b["platform"]
        agree, disagree, weak = [], [], []
        if pb in same_picture.get(pa, ()):
            agree.append("same picture")
        elif pa in hashes and pb in hashes and counts[hashes[pa]] < 3 and counts[hashes[pb]] < 3:
            d = _picture_distance(hashes[pa], hashes[pb])
            if d is not None and d >= DIFFERENT_PICTURE:
                weak.append("different pictures")
        if pb in links.get(pa, ()):
            agree.append("one links to the other")
        na, nb = names.get(pa), names.get(pb)
        if na and nb:
            if na.strip().lower() == nb.strip().lower():
                agree.append(f"same name ({na})")
            else:
                disagree.append(f"different names ({na}; {nb})")
        ca, cb = set(a.get("location_countries") or ()), set(b.get("location_countries") or ())
        if ca and cb:
            if ca & cb:
                agree.append(f"same country ({', '.join(sorted(ca & cb))})")
            else:
                disagree.append(f"different countries ({', '.join(sorted(ca))}; {', '.join(sorted(cb))})")
        if not (agree or disagree or weak):
            continue
        if agree and not disagree:
            verdict = TIED
        elif disagree and not agree:
            verdict = DIFFERENT
        elif agree and disagree:
            verdict = MIXED
        else:
            verdict = WEAK
        out.append({"a": pa, "b": pb, "agrees": agree, "disagrees": disagree + weak,
                    "verdict": verdict})
    rank = {DIFFERENT: 0, MIXED: 1, TIED: 2, WEAK: 3}
    out.sort(key=lambda p: (rank[p["verdict"]], -len(p["agrees"]) - len(p["disagrees"]),
                            p["a"].lower(), p["b"].lower()))
    per = {}
    for p in out:
        for me, other in ((p["a"], p["b"]), (p["b"], p["a"])):
            entry = per.setdefault(me, {"tied": [], "different": []})
            if p["verdict"] == TIED:
                entry["tied"].append(other)
            elif p["verdict"] == DIFFERENT:
                entry["different"].append(other)
    return {"schema": SCHEMA, "pairs": out[:MAX_PAIRS], "pairs_total": len(out),
            "per_account": per,
            "note": "The same username on two sites is often two people. Pairs with no "
                    "signal either way are left out."}


def names_by_platform(names: Dict[str, List[str]]) -> Dict[str, str]:
    """{name: [platforms]} (names_on_profiles) -> {platform: name}."""
    out = {}
    for name, platforms in names.items():
        for p in platforms:
            out.setdefault(p, name)
    return out


def line(p: dict) -> str:
    parts = []
    if p["agrees"]:
        parts.append("agree: " + ", ".join(p["agrees"]))
    if p["disagrees"]:
        parts.append("differ: " + ", ".join(p["disagrees"]))
    return f"{p['a']} and {p['b']}: {p['verdict']} ({'; '.join(parts)})"
