"""
Helix: STIX 2.1 export (--format stix).

A bundle that threat intelligence platforms (OpenCTI, MISP and others that
read STIX 2.1) can take in as it is:

  identity       Helix, the system that made the observation
  observed-data  one per scan, with when it ran, pointing at what was found
  user-account   one per confirmed account (account_login, account_type, the
                 profile address and Helix's grade as x_helix_ properties, and
                 account_created where the site publishes when it was made)
  email-addr     the address, for an email scan
  url            the profile address of each account

Only confirmed accounts go in. Unconfirmed hits and sites with no clear
answer are counted in the observed-data object (x_helix_unanswered), never
reported as accounts. Cyber observable ids are the deterministic UUIDv5 ids
the STIX 2.1 standard defines, so the same account gets the same id in every
export.
"""

import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from helix_osint import __version__, evidence, people

SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")   # STIX 2.1, 2.9
HELIX_IDENTITY = "identity--" + str(uuid.uuid5(SCO_NAMESPACE, "helix-osint"))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _sco_id(kind: str, props: Dict) -> str:
    body = json.dumps(props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(SCO_NAMESPACE, body)}"


def _slug(platform: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(platform).lower()).strip("-") or "site"


def _stamp(value: str) -> str:
    """An RFC 3339 UTC timestamp STIX accepts, from Helix's ISO time."""
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    except ValueError:
        return _now()


def bundle(target: str, target_type: str, results: List[Dict], started_utc: str = "",
           finished_utc: str = "", purpose: str = "", who: Optional[Dict] = None) -> Dict:
    now = _now()
    helix = {"type": "identity", "spec_version": "2.1", "id": HELIX_IDENTITY,
             "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
             "name": "Helix", "identity_class": "system",
             "description": "Helix username and email OSINT (https://github.com/thalha-a9/helix)"}
    objects: List[Dict] = []
    refs: List[str] = []
    account_ids: Dict[str, str] = {}
    if target_type == "email":
        e = {"type": "email-addr", "spec_version": "2.1", "value": target}
        e["id"] = _sco_id("email-addr", {"value": target})
        objects.append(e)
        refs.append(e["id"])
    for r in sorted((r for r in results if r.get("found")), key=lambda x: str(x.get("platform")).lower()):
        account_type = _slug(r.get("platform", ""))
        login = target if target_type == "username" else str(r.get("url", ""))
        acc = {"type": "user-account", "spec_version": "2.1", "account_login": login,
               "account_type": account_type}
        acc["id"] = _sco_id("user-account", {"account_login": login, "account_type": account_type})
        if r.get("og_title"):
            acc["display_name"] = str(r["og_title"])[:200]
        acc["x_helix_platform"] = r.get("platform")
        acc["x_helix_url"] = r.get("url")
        acc["x_helix_identity_confidence"] = r.get("identity_confidence") or "LOW"
        acc["x_helix_evidence"] = list(r.get("evidence") or [])
        if r.get("account_made"):            # from the site's own API (helix_osint.timeline)
            acc["account_created"] = f"{r['account_made']}T00:00:00Z"
        if r.get("first_archived"):
            acc["x_helix_first_archived"] = r["first_archived"]
        objects.append(acc)
        refs.append(acc["id"])
        account_ids[r.get("platform")] = acc["id"]
        if r.get("url"):
            u = {"type": "url", "spec_version": "2.1", "value": r["url"]}
            u["id"] = _sco_id("url", {"value": r["url"]})
            objects.append(u)
            refs.append(u["id"])
    s = evidence.summarise(results)
    first = _stamp(started_utc) if started_utc else now
    last = _stamp(finished_utc) if finished_utc else now
    observed = {
        "type": "observed-data", "spec_version": "2.1",
        "id": f"observed-data--{uuid.uuid4()}", "created": now, "modified": now,
        "created_by_ref": HELIX_IDENTITY, "first_observed": first, "last_observed": last,
        "number_observed": 1,
        "object_refs": refs or [],
        "x_helix_version": __version__,
        "x_helix_target": target, "x_helix_target_type": target_type,
        "x_helix_purpose": evidence.one_line(purpose) or evidence.PURPOSE_NOT_STATED,
        "x_helix_attempted": s["attempted"], "x_helix_answered": s["answered"],
        "x_helix_unanswered": s["unanswered"],
        "x_helix_unconfirmed": sum(1 for r in results if r.get("unconfirmed")),
        "x_helix_note": ("Each account was re-checked against made-up names. Sites with no "
                         "clear answer are counted here, not reported as accounts."),
    }
    out = [helix] + objects
    if refs:                                   # STIX needs at least one reference
        out.append(observed)
    for p in people.real_groups(who):          # one grouping per probable person
        members = [account_ids[a["platform"]] for a in p["accounts"] if a["platform"] in account_ids]
        if len(members) < 2:
            continue
        out.append({
            "type": "grouping", "spec_version": "2.1", "id": f"grouping--{uuid.uuid4()}", "created": now, "modified": now,
            "created_by_ref": HELIX_IDENTITY, "context": "unspecified", "name": f"{p['sure']}: {people.headline(p)}",
            "description": "; ".join(f"{a['platform']}: {', '.join(a['why'])}" for a in p["accounts"]),
            "object_refs": sorted(set(members)), "x_helix_verdict": p["sure"], "x_helix_note": who["note"]})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": out}


def save(label: str, target: str, target_type: str, results: List[Dict], out_dir: str,
         started_utc: str = "", finished_utc: str = "", purpose: str = "", who: Optional[Dict] = None) -> str:
    path = os.path.join(out_dir, f"{label}_stix.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(bundle(target, target_type, results, started_utc, finished_utc, purpose, who),
                  f, indent=1, ensure_ascii=False)
    return path
