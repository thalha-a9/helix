"""
False positives on made-up usernames: Helix against other username tools.

A made-up username (12 random lower-case letters and digits) has no account
anywhere, so every account a tool reports for it is a false positive. This
script reads each tool's raw output from a runs folder made by
bench/fp_run.sh and counts what each reported.

    python -m bench.fp_compare RUNS_DIR [--json OUT.json] [--md OUT.md]

How each tool's output is read:

  helix      the JSON on standard output (--json): accounts[]
  sherlock   lines starting "[+]" on standard output (--print-found)
  maigret    the simple JSON report (-J simple): entries whose
             status.status is "Claimed", leaving out "similarSearch" sites
             as Maigret's own count does ("returned N accounts")
  blackbird  its JSON report for that name: entries with status "FOUND"
             (with no report, its "No accounts were found" line counts as 0)
  consensus  its JSON report (-o): findings[] with status "found"

A tool that failed to run for a name is listed as failed for that name, never
counted as zero.
"""

import argparse
import glob
import json
import os
import re
import sys
from typing import Dict, List, Optional

TOOLS = ("helix", "sherlock", "maigret", "blackbird", "consensus")


def _times(folder: str) -> Dict[str, Dict]:
    out = {}
    try:
        lines = open(os.path.join(folder, "times.txt"), encoding="utf-8").read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = re.match(r"(\w+?)(?:_retry)? exit=(-?\d+) seconds=(\d+)", line)
        if m:
            out[m.group(1)] = {"exit": int(m.group(2)), "seconds": int(m.group(3))}
    return out


def helix(folder: str) -> Optional[List[str]]:
    try:
        d = json.load(open(os.path.join(folder, "helix.out"), encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return [f"{a['platform']} {a['url']}" for a in d.get("accounts", [])]


def helix_sites(folder: str) -> Optional[int]:
    try:
        return json.load(open(os.path.join(folder, "helix.out"), encoding="utf-8"))["summary"]["attempted"]
    except (OSError, ValueError, KeyError):
        return None


def sherlock(folder: str) -> Optional[List[str]]:
    try:
        text = open(os.path.join(folder, "sherlock.out"), encoding="utf-8", errors="replace").read()
    except OSError:
        return None
    return [ln[3:].strip() for ln in re.sub(r"\x1b\[[0-9;]*m", "", text).splitlines()
            if ln.startswith("[+]")]


def maigret(folder: str) -> Optional[List[str]]:
    files = glob.glob(os.path.join(folder, "maigret", "report_*_simple.json"))
    if not files:
        return None
    d = json.load(open(files[0], encoding="utf-8"))
    return sorted(f"{k} {v.get('url_user', '')}" for k, v in d.items()
                  if isinstance(v, dict) and (v.get("status") or {}).get("status") == "Claimed"
                  and not (v.get("site") or {}).get("similarSearch"))


def blackbird(folder: str) -> Optional[List[str]]:
    name = os.path.basename(os.path.normpath(folder))
    files = glob.glob(os.path.join(folder, "blackbird", f"{glob.escape(name)}_*", "*.json"))
    if not files:
        # Blackbird writes no JSON file when it finds nothing; it says so instead
        if "No accounts were found" in _text(folder, "blackbird.out"):
            return []
        return None
    d = json.load(open(files[0], encoding="utf-8"))
    return sorted(f"{x.get('name')} {x.get('url')}" for x in d if x.get("status") == "FOUND")


def consensus(folder: str) -> Optional[List[str]]:
    try:
        d = json.load(open(os.path.join(folder, "consensus.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return sorted(f"{x.get('site')} {x.get('url')}" for x in d.get("findings", [])
                  if x.get("status") == "found")


def _text(folder: str, name: str) -> str:
    try:
        return re.sub(r"\x1b\[[0-9;]*m", "", open(os.path.join(folder, name), encoding="utf-8",
                                                   errors="replace").read())
    except OSError:
        return ""


def sites_asked(folder: str) -> Dict[str, Optional[int]]:
    """How many sites (or checks) each tool says it asked, where it says so."""
    out = {"helix": helix_sites(folder), "sherlock": None, "maigret": None,
           "blackbird": None, "consensus": None}
    try:
        out["sherlock"] = int(open(os.path.join(folder, "sherlock.sites")).read().strip())
    except (OSError, ValueError):
        pass
    m = re.search(r"Starting a search on top (\d+) sites", _text(folder, "maigret.out"))
    out["maigret"] = int(m.group(1)) if m else None
    m = re.findall(r"\((\d+)/(\d+)\)", _text(folder, "blackbird.out"))
    out["blackbird"] = int(m[-1][1]) if m else None
    try:
        counts = json.load(open(os.path.join(folder, "consensus.json"), encoding="utf-8"))["counts"]
        out["consensus"] = sum(counts.values())
    except (OSError, ValueError, KeyError):
        pass
    return out


READERS = {"helix": helix, "sherlock": sherlock, "maigret": maigret,
           "blackbird": blackbird, "consensus": consensus}


def compare(runs: str) -> Dict:
    names = sorted(n for n in os.listdir(runs) if os.path.isdir(os.path.join(runs, n))
                   and os.path.exists(os.path.join(runs, n, "times.txt")))
    per_name = {}
    totals = {t: {"names": 0, "false_accounts": 0, "seconds": 0, "failed": 0, "sites_asked": []}
              for t in TOOLS}
    for n in names:
        folder = os.path.join(runs, n)
        times = _times(folder)
        asked = sites_asked(folder)
        row = {"sites_asked": asked}
        for t in TOOLS:
            found = READERS[t](folder)
            ok = found is not None and times.get(t, {}).get("exit", 1) == 0
            row[t] = {"ok": ok, "seconds": times.get(t, {}).get("seconds"), "sites_asked": asked[t],
                      "false_accounts": len(found) if ok else None,
                      "reported": found if ok else None}
            if ok:
                totals[t]["names"] += 1
                totals[t]["false_accounts"] += len(found)
                totals[t]["seconds"] += row[t]["seconds"] or 0
                if asked[t]:
                    totals[t]["sites_asked"].append(asked[t])
            else:
                totals[t]["failed"] += 1
        per_name[n] = row
    return {"schema": "helix.bench.fp.v1", "names": names, "per_name": per_name, "totals": totals}


def markdown(result: Dict, versions: Dict[str, str]) -> str:
    t = result["totals"]
    lines = ["| Tool | Version | Sites asked per name | Made-up names run | False accounts reported | Per name (average) | Time per name (average) |",
             "|---|---|---|---|---|---|---|"]
    for tool in TOOLS:
        x = t[tool]
        if not x["names"]:
            lines.append(f"| {tool.capitalize()} | {versions.get(tool, '')} | | 0 | failed to run | | |")
            continue
        sa = x["sites_asked"]
        asked = (f"{min(sa):,}" if min(sa) == max(sa) else f"{min(sa):,} to {max(sa):,}") if sa else "not stated"
        lines.append(f"| {tool.capitalize()} | {versions.get(tool, '')} | {asked} | {x['names']} | "
                     f"**{x['false_accounts']}** | {x['false_accounts'] / x['names']:.1f} | "
                     f"{x['seconds'] / x['names']:.0f} s |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("runs")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    ap.add_argument("--versions", default="", help="tool=version,tool=version")
    a = ap.parse_args(argv)
    result = compare(a.runs)
    versions = dict(kv.split("=", 1) for kv in a.versions.split(",") if "=" in kv)
    result["versions"] = versions
    md = markdown(result, versions)
    print(md)
    if a.json_out:
        json.dump(result, open(a.json_out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    if a.md_out:
        open(a.md_out, "w", encoding="utf-8").write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
