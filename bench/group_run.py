"""
How often does Helix put accounts of different owners in one group?

    python -m bench.group_run --out DIR [--names a,b,c]
    python -m bench.group_run --out DIR --count      (count again, no requests)

Only organisations and projects are looked up, never private people. Two
counts come out:

1. Across names. Accounts of two different organisations never have one
   owner, so every tie between them is wrong. Each pair of organisations is
   put together as if both had the same username, which makes it easier for
   Helix to go wrong than a real scan does.
2. Within a name. Every group Helix made is written to groups.md with its
   reasons and addresses, so that anyone can open the pages and judge it.
"""

import argparse
import asyncio
import itertools
import json
import os
import time

from helix_osint import __version__, api, people

NAMES = "mozilla,debian,wikipedia,unicef,greenpeace,spotify,duolingo,raspberrypi,netflix,blender"
KEEP = ("platform", "url", "found", "profile", "bio_links", "email_tied")


async def scan(name: str, out: str) -> None:
    t = time.time()
    r = await api.scan(name, sources="all", quick=True, purpose="grouping benchmark")
    rows = [{k: a[k] for k in KEEP if k in a} for a in r["accounts"]]
    with open(os.path.join(out, f"{name}.json"), "w", encoding="utf-8") as f:
        json.dump({"name": name, "helix": __version__, "seconds": round(time.time() - t, 1),
                   "answered": r["summary"]["answered"], "accounts": rows}, f, ensure_ascii=False, indent=1, sort_keys=True)
    print(f"  {name}: {len(rows)} accounts, {time.time() - t:.0f} s", flush=True)


def across(a: dict, b: dict) -> tuple:
    """(pairs looked at, wrong pairs with their reasons) for two organisations."""
    rows = [dict(r, platform=f"{r['platform']} ({d['name']})") for d in (a, b) for r in d["accounts"]]
    whose = {f"{r['platform']} ({d['name']})": d["name"] for d in (a, b) for r in d["accounts"]}
    wrong = []
    for p in people.group(rows, a["name"])["people"]:
        accounts = [x["platform"] for x in p["accounts"]]
        for x, y in itertools.combinations(accounts, 2):
            if whose[x] != whose[y]:
                wrong.append({"a": x, "b": y, "ties": [t for t in p["ties"] if whose[t["a"]] != whose[t["b"]]]})
    return len(a["accounts"]) * len(b["accounts"]), wrong


def count(out: str) -> dict:
    data = [json.load(open(os.path.join(out, f), encoding="utf-8")) for f in sorted(os.listdir(out))
            if f.endswith(".json") and f != "summary.json"]
    pairs, wrong, lines, grouped = 0, [], ["# Every group, for checking by hand", ""], 0
    for a, b in itertools.combinations(data, 2):
        n, bad = across(a, b)
        pairs += n
        wrong += bad
    rows = []
    for d in data:
        who = people.group(d["accounts"], d["name"])
        real = people.real_groups(who)
        size = sum(len(p["accounts"]) for p in real)
        grouped += size
        rows.append({"name": d["name"], "accounts": len(d["accounts"]), "groups": len(real), "in_groups": size,
                     "say_who_they_are": len(who["people"]) - len(real), "not_enough_to_say": len(who["unknown"])})
        lines += [f"## {d['name']}", ""]
        for n, p in enumerate(real, 1):
            lines += [f"{n}. {people.headline(p)} ({people.verdict(p)})", ""]
            lines += [f"   - {x['platform']}: {'; '.join(x['why'])} {x['url']}" for x in p["accounts"]] + [""]
    summary = {"helix": __version__, "organisations": len(data), "accounts": sum(len(d["accounts"]) for d in data),
               "across_names": {"pairs": pairs, "wrong": len(wrong), "each": wrong}, "within_names": rows, "in_groups": grouped}
    json.dump(summary, open(os.path.join(out, "summary.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    open(os.path.join(out, "groups.md"), "w", encoding="utf-8").write("\n".join(lines))
    print(f"{summary['accounts']} accounts of {len(data)} organisations. Across names: {len(wrong)} wrong of {pairs} pairs.")
    for r in rows:
        print("  ", r)
    return summary


async def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True)
    p.add_argument("--names", default=NAMES)
    p.add_argument("--count", action="store_true", help="count from the saved files, ask nobody")
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if not a.count:
        for name in a.names.split(","):
            await scan(name.strip(), a.out)
    count(a.out)


if __name__ == "__main__":
    asyncio.run(main())
