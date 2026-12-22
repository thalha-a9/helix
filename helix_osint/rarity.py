"""
Helix: how rare a username is.

"Same username" means little for `alex` and a lot for `xq7_pandaking`. The
score is the surprise, in bits, of the name under a small letter model: how
likely each letter is after the two before it, counted over about 15,800
usernames (the public test accounts of the site databases Helix reads). It
follows Perito et al., "How Unique and Traceable are Usernames?" (2011),
which found that rare names used on two services usually belong to one
person, and common ones do not.

The model is only counts of letter triples: no username can be read from it.
Rebuild it with `python -m helix_osint.rarity`.
"""

import json
import math
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Iterable

MODEL = Path(__file__).parent / "data" / "username_letters.json"
SCHEMA = "helix.username-letters.v1"
COMMON, UNCOMMON, RARE = "common", "uncommon", "rare"
UNCOMMON_FROM = 24.0
RARE_FROM = 38.0
_ALPHABET = 40
_SMOOTH = 0.1
# Names thousands of people pick, which letters alone make look less common.
_EVERYDAY = {"johndoe", "janedoe", "testuser", "username", "anonymous", "administrator", "john_doe",
             "jane_doe", "john.doe", "jane.doe", "mrrobot", "darkknight", "ironman", "superman", "batman"}


def train(names: Iterable[str]) -> dict:
    three = Counter()
    for u in {n.lower() for n in names if n}:
        s = "^^" + u + "$"
        three.update(s[i - 2:i + 1] for i in range(2, len(s)))
    return {"schema": SCHEMA, "names": len({n.lower() for n in names if n}),
            "letters": {k: v for k, v in sorted(three.items()) if v > 1}}


@lru_cache(maxsize=1)
def _model():
    data = json.loads(MODEL.read_text(encoding="utf-8"))
    three = data["letters"]
    two = Counter()
    for k, v in three.items():
        two[k[:2]] += v
    return three, two


@lru_cache(maxsize=4096)
def bits(username: str) -> float:
    """The name's surprise in bits; more is rarer."""
    three, two = _model()
    s = "^^" + username.lower() + "$"
    return round(sum(-math.log2((three.get(s[i - 2:i + 1], 0) + _SMOOTH) / (two.get(s[i - 2:i], 0) + _SMOOTH * _ALPHABET))
                     for i in range(2, len(s))), 1)


def level(username: str) -> str:
    if username.lower() in _EVERYDAY:
        return COMMON
    b = bits(username)
    return COMMON if b < UNCOMMON_FROM else UNCOMMON if b < RARE_FROM else RARE


def describe(username: str) -> dict:
    return {"username": username, "bits": bits(username), "level": level(username),
            "meaning": {COMMON: "many people use it, so the same name on two sites says little",
                        UNCOMMON: "the same name on two sites is a weak sign of one person",
                        RARE: "the same name on two sites is a fair sign of one person"}[level(username)]}


async def _rebuild() -> None:
    from helix_osint import sources
    pm = await sources.load(wmn=True, sherlock=True, maigret=True)
    names = [d["known"] for p in pm.values() for d in [p] + list(p.get("alternates") or [])
             if isinstance(d.get("known"), str)]
    model = train(names)
    MODEL.write_text(json.dumps(model, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{MODEL}: {model['names']} names, {len(model['letters'])} letter triples")


if __name__ == "__main__":
    import asyncio
    asyncio.run(_rebuild())
