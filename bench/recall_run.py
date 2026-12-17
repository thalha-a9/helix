"""
Real accounts found: Helix, Sherlock and Maigret on the test accounts their
own databases publish.

Every site in Sherlock's database names an account that exists there
(username_claimed), put there by the Sherlock project for testing. This
script takes the sites that Sherlock, Maigret and Helix all cover (matched
by profile address), asks each tool for that site's published test account
on that site alone, and records which tools found it.

A "found" proves nothing on a site that says "found" for any name, so each
tool is also asked, on the same sites, for a made-up name of the same
length. A tool's find counts only where it did not also "find" the made-up
name there. An account no tool finds that way has probably been deleted and
is left out: recall here is "of the test accounts some tool really found, how
many did each find". The raw counts, before that check, are kept too. No
one's private account is used: only the test accounts the projects publish.

    python -m bench.recall_run SHERLOCK_DATA_JSON MAIGRET_DATA_JSON OUT_DIR \\
        --sherlock-bin PATH --maigret-bin PATH [--limit N] [--seed S]

Each tool runs as shipped: Helix with its daily switched-off list, control
probe and second attempts; Sherlock with --timeout 15; Maigret with -a.
"""

import argparse
import asyncio
import glob
import json
import os
import random
import re
import secrets
import string
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from typing import Dict, List

from helix_osint.platform_schema import profile_key


def sherlock_sites(path: str) -> Dict[str, dict]:
    data = json.load(open(path, encoding="utf-8"))
    out = {}
    for name, s in data.items():
        if not isinstance(s, dict) or "url" not in s or not s.get("username_claimed"):
            continue
        out[name] = {"url": s["url"].replace("{}", "{username}"), "claimed": s["username_claimed"]}
    return out


def maigret_sites(path: str) -> Dict[str, dict]:
    data = json.load(open(path, encoding="utf-8")).get("sites", {})
    return {name: {"url": s["url"].replace("{username}", "{username}")}
            for name, s in data.items() if isinstance(s, dict) and s.get("url")}


async def helix_sites() -> Dict[str, dict]:
    from helix_osint import health, sources
    pm = await sources.load(wmn=True, sherlock=True, maigret=True)
    kept, _ = health.apply_switched_off(pm, health.load_switched_off())
    # Switched-off sites are kept in the map with a mark: Helix as shipped does
    # not ask them, so they count as not found.
    return {name: {**p, "_off": name not in kept} for name, p in pm.items()}


def common(sher: Dict[str, dict], mai: Dict[str, dict], hel: Dict[str, dict]) -> List[dict]:
    by_m = {profile_key(s["url"]): n for n, s in mai.items()}
    by_h = {profile_key(p.get("url", "")): n for n, p in hel.items()}
    rows = []
    for name, s in sher.items():
        key = profile_key(s["url"])
        if key in by_m and key in by_h:
            rows.append({"key": key, "claimed": s["claimed"], "sherlock": name,
                         "maigret": by_m[key], "helix": by_h[key]})
    return sorted(rows, key=lambda r: r["key"])


def made_up(like: str) -> str:
    """A random name the length of `like` (at least 6), letters and digits."""
    n = max(6, len(like))
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def run_sherlock(binary: str, username: str, sites: List[str], tmp: str) -> set:
    cmd = [binary, username, "--print-found", "--no-color", "--timeout", "15", "--folderoutput", tmp]
    for s in sites:
        cmd += ["--site", s]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=900).stdout
    found = set()
    for line in re.sub(r"\x1b\[[0-9;]*m", "", out).splitlines():
        m = re.match(r"\[\+\]\s+([^:]+):", line.strip())
        if m:
            found.add(m.group(1).strip())
    return found


def run_maigret(binary: str, username: str, sites: List[str], tmp: str) -> set:
    cmd = [binary, username, "-a", "--no-color", "--no-progressbar", "-J", "simple",
           "--folderoutput", tmp, "--timeout", "15"]
    for s in sites:
        cmd += ["--site", s]
    subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    found = set()
    for f in glob.glob(os.path.join(tmp, f"report_{username}_simple.json")):
        for name, v in json.load(open(f, encoding="utf-8")).items():
            if isinstance(v, dict) and (v.get("status") or {}).get("status") == "Claimed":
                found.add(name)
    return found


async def run_helix(username: str, sites: Dict[str, dict]) -> set:
    from helix_osint.checker import check_username
    asked = {n: p for n, p in sites.items() if not p.get("_off")}
    if not asked:
        return set()
    results = await check_username(username, platforms=asked)
    from helix_osint.verifier import run_local_verifier
    results, _ = run_local_verifier(results, username)
    return {r["platform"] for r in results if r.get("found")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("sherlock_data")
    ap.add_argument("maigret_data")
    ap.add_argument("out")
    ap.add_argument("--sherlock-bin", required=True)
    ap.add_argument("--maigret-bin", required=True)
    ap.add_argument("--limit", type=int, default=0, help="sites to sample (0: all in common)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--workers", type=int, default=8, help="Sherlock and Maigret runs side by side")
    a = ap.parse_args(argv)

    hel = asyncio.run(helix_sites())
    rows = common(sherlock_sites(a.sherlock_data), maigret_sites(a.maigret_data), hel)
    if a.limit and len(rows) > a.limit:
        random.Random(a.seed).shuffle(rows)
        rows = sorted(rows[:a.limit], key=lambda r: r["key"])
    groups = defaultdict(list)
    for r in rows:
        groups[r["claimed"]].append(r)
    print(f"{len(rows)} sites in all three databases, {len(groups)} test accounts", file=sys.stderr)

    os.makedirs(a.out, exist_ok=True)
    times = {"helix": 0.0, "sherlock": 0.0, "maigret": 0.0}
    from concurrent.futures import ThreadPoolExecutor

    def other_tools(item):
        """Sherlock and Maigret for one test account and for a made-up name of
        its length, on that account's sites only."""
        user, rs = item
        fake = made_up(user)
        got = {}
        for tool, run, names in (("sherlock", run_sherlock, [r["sherlock"] for r in rs]),
                                 ("maigret", run_maigret, [r["maigret"] for r in rs])):
            binary = a.sherlock_bin if tool == "sherlock" else a.maigret_bin
            t = time.time()
            for who in (user, fake):
                with tempfile.TemporaryDirectory() as tmp:
                    got[(tool, who == fake)] = run(binary, who, names, tmp)
            got[(tool, "seconds")] = time.time() - t
        return user, fake, got

    # The other tools start slowly (Maigret loads its database each time), so
    # several test accounts run side by side; each run still asks only its sites.
    done = 0
    fakes = {}
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        for user, fake, got in pool.map(other_tools, sorted(groups.items())):
            rs = groups[user]
            fakes[user] = fake
            for tool in ("sherlock", "maigret"):
                times[tool] += got[(tool, "seconds")]
            for r in rs:
                r["made_up"] = fake
                r["found"] = {"helix": False, "sherlock": r["sherlock"] in got[("sherlock", False)],
                              "maigret": r["maigret"] in got[("maigret", False)]}
                r["made_up_found"] = {"helix": False,
                                      "sherlock": r["sherlock"] in got[("sherlock", True)],
                                      "maigret": r["maigret"] in got[("maigret", True)]}
                r["helix_switched_off"] = bool(hel[r["helix"]].get("_off"))
            done += 1
            print(f"  {done}/{len(groups)} {user}: {len(rs)} site(s)", file=sys.stderr)
    for user, rs in sorted(groups.items()):
        t = time.time()
        sites = {r["helix"]: hel[r["helix"]] for r in rs}
        got_h = asyncio.run(run_helix(user, sites))
        fake_h = asyncio.run(run_helix(fakes[user], sites))
        times["helix"] += time.time() - t
        for r in rs:
            r["found"]["helix"] = r["helix"] in got_h
            r["made_up_found"]["helix"] = r["helix"] in fake_h

    out = {"schema": "helix.bench.recall.v1", "sites": rows, "seconds": times}
    json.dump(out, open(os.path.join(a.out, "recall.json"), "w", encoding="utf-8"), indent=1)
    print(summary(out))
    return 0


TOOLS = ("helix", "sherlock", "maigret")


def real(r: dict, tool: str) -> bool:
    """The tool found the test account and did not also "find" the made-up name."""
    return r["found"][tool] and not r.get("made_up_found", {}).get(tool, False)


def summary(out: dict) -> str:
    rows = out["sites"]
    live = [r for r in rows if any(real(r, t) for t in TOOLS)]
    raw_live = [r for r in rows if any(r["found"].values())]
    lines = [f"Sites in all three databases, sampled: {len(rows)}",
             f"Test account really found by at least one tool: {len(live)} "
             f"(found there, and a made-up name of the same length was not; the other "
             f"{len(rows) - len(live)} are left out)", "",
             "| Tool | Real test accounts found | Share | Sites that also \"found\" the made-up name |",
             "|---|---|---|---|"]
    for tool in TOOLS:
        n = sum(1 for r in live if real(r, tool))
        fake = sum(1 for r in rows if r.get("made_up_found", {}).get(tool))
        lines.append(f"| {tool.capitalize()} | {n} of {len(live)} | {100 * n / max(len(live), 1):.0f}% | {fake} |")
    lines += ["", f"Before the made-up-name check: a test account was reported by at least one tool "
                  f"on {len(raw_live)} sites; "
                  + ", ".join(f"{t.capitalize()} {sum(1 for r in raw_live if r['found'][t])}" for t in TOOLS) + "."]
    off = sum(1 for r in live if r["helix_switched_off"] and not real(r, "helix"))
    if off:
        lines.append(f"Of the real accounts Helix missed, {off} were on sites its daily check had "
                     f"switched off, which a scan does not ask.")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
