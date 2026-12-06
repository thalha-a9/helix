"""
Helix: the identity tree.

From one username, the accounts found, the other handles those profiles
declare (followed by --pivot, every hit verified by the control probe), and
the email addresses written in their bios (checked on Gravatar only, which
sends nothing to the address). Each account keeps its grade, and each handle
or address says which profiles declared it: one declaration is a lead, two
from different profiles is stronger.

Nothing here looks anything up that the pivot did not; it only arranges what
was found and checks the addresses. Names and addresses on the left-out list
are never followed.
"""

import re
from typing import Dict, Iterable, List, Optional, Set

from helix_osint import leftout
from helix_osint.pivot import _extract_aliases

SCHEMA = "helix.tree.v1"

_EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})\b")
_SKIP_EMAIL = re.compile(r"^(?:no-?reply|donotreply|example|test|user|name|email|your)@|@(?:example\.|test\.)", re.I)


def emails_in(result: Dict) -> Set[str]:
    """Email addresses a found profile writes in its bio, lower case."""
    text = " ".join(str(result.get(k) or "") for k in ("declared_bio",))
    out = set()
    for m in _EMAIL.findall(text):
        e = m.strip(".").lower()
        if not _SKIP_EMAIL.search(e):
            out.add(e)
    return out


def _account(r: Dict) -> Dict:
    return {"platform": r.get("platform"), "url": r.get("url"),
            "identity_confidence": r.get("identity_confidence") or "LOW",
            "evidence": list(r.get("evidence") or [])}


def _declarations(owner: str, found: Iterable[Dict], into: Dict[str, List[Dict]], kind: str):
    for r in found:
        names = (_extract_aliases(r.get("bio_links") or {}) if kind == "handle" else emails_in(r))
        for name in names:
            into.setdefault(name, []).append({"by": owner, "platform": r.get("platform")})


def _strength(declared_by: List[Dict]) -> str:
    profiles = {(d["by"], d["platform"]) for d in declared_by}
    if len(profiles) >= 2:
        return f"declared by {len(profiles)} profiles"
    return "declared by 1 profile (a lead)"


def build(root: str, root_results: List[Dict], pivot_map: Optional[Dict[str, Dict]] = None,
          email_results: Optional[Dict[str, List[Dict]]] = None) -> Dict:
    """The tree as plain data. `pivot_map` is pivot_scan()'s result, and
    `email_results` maps each address checked to its results."""
    pivot_map = pivot_map or {}
    email_results = email_results or {}
    root_found = [r for r in root_results if r.get("found")]

    handles: Dict[str, List[Dict]] = {}
    emails: Dict[str, List[Dict]] = {}
    _declarations(root.lower(), root_found, handles, "handle")
    _declarations(root.lower(), root_found, emails, "email")
    for alias, pd in pivot_map.items():
        _declarations(alias, pd.get("found") or [], handles, "handle")
        _declarations(alias, pd.get("found") or [], emails, "email")

    def node(name: str, depth: int, found: List[Dict], unconfirmed: int) -> Dict:
        return {"handle": name, "depth": depth,
                "declared_by": handles.get(name, []),
                "tie": _strength(handles.get(name, [])) if depth else "the username searched",
                "accounts": [_account(r) for r in found],
                "unconfirmed": unconfirmed, "children": [], "emails": []}

    nodes = {root.lower(): node(root.lower(), 0, root_found,
                                sum(1 for r in root_results if r.get("unconfirmed")))}
    for alias, pd in sorted(pivot_map.items(), key=lambda kv: (kv[1].get("depth", 9), kv[0])):
        results = pd.get("results") or []
        nodes[alias] = node(alias, pd.get("depth", 1), pd.get("found") or [],
                            sum(1 for r in results if r.get("unconfirmed")))
    for alias, n in nodes.items():
        if not n["depth"]:
            continue
        parents = [d["by"] for d in n["declared_by"] if d["by"] in nodes and d["by"] != alias]
        parent = min(parents, key=lambda p: (nodes[p]["depth"], p)) if parents else root.lower()
        nodes[parent]["children"].append(n)

    for address, declared in sorted(emails.items()):
        owner = min((d["by"] for d in declared if d["by"] in nodes),
                    key=lambda p: (nodes[p]["depth"], p), default=root.lower())
        found = [r for r in email_results.get(address, []) if r.get("found")]
        nodes[owner]["emails"].append({
            "email": address, "declared_by": declared, "tie": _strength(declared),
            "checked": address in email_results,
            "accounts": [_account(r) for r in found]})

    def count(n: Dict) -> int:
        return len(n["accounts"]) + sum(len(e["accounts"]) for e in n["emails"]) + \
            sum(count(c) for c in n["children"])

    tree = nodes[root.lower()]
    return {"schema": SCHEMA, "root": root.lower(), "handles": len(nodes) - 1,
            "emails": len(emails), "accounts": count(tree), "tree": tree}


def to_follow(found: Iterable[Dict], seen: Set[str], tokens=None) -> List[str]:
    """Bio email addresses not yet checked and not on the left-out list."""
    tokens = leftout.load() if tokens is None else tokens
    out = []
    for r in found:
        for e in sorted(emails_in(r)):
            if e not in seen and not leftout.is_left_out(e, tokens):
                seen.add(e)
                out.append(e)
    return out


def lines(tree: Dict) -> List[str]:
    """The tree as plain text lines, for the terminal."""
    out: List[str] = []

    def accounts(items: List[Dict]) -> str:
        if not items:
            return "no accounts"
        shown = ", ".join(f"{a['platform']} {a['identity_confidence']}" for a in items[:6])
        more = f" and {len(items) - 6} more" if len(items) > 6 else ""
        return f"{len(items)} account{'s' if len(items) != 1 else ''}: {shown}{more}"

    def walk(n: Dict, indent: str):
        head = f"@{n['handle']}" + ("" if not n["depth"] else f"  ({n['tie']}, via "
                                    + ", ".join(sorted({d['platform'] for d in n['declared_by']})) + ")")
        out.append(f"{indent}{head}")
        out.append(f"{indent}    {accounts(n['accounts'])}"
                   + (f"; {n['unconfirmed']} unconfirmed" if n["unconfirmed"] else ""))
        for e in n["emails"]:
            state = accounts(e["accounts"]) if e["checked"] else "not checked"
            out.append(f"{indent}    email {e['email']}  ({e['tie']}): {state}")
        for c in n["children"]:
            walk(c, indent + "    ")
    walk(tree["tree"], "")
    return out
