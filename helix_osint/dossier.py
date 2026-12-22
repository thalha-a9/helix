"""
Helix: the dossier (--dossier).

One folder, and the same as one zip file, that holds everything a scan made:
the sealed record and its site list, the pages as they were received, the
reports (HTML, PDF when it can be made, JSON, CSV, text), the graph, the
identity tree, and an index page that says, for every account, why Helix
ties it to the others. A manifest lists every file with its SHA-256, and the
manifest's own hash is printed, so anyone can check later that nothing was
added, removed or changed:

    helix-osint --verify-dossier results/janeroe/janeroe_dossier.zip

The index page has no scripts and loads nothing from anywhere.
"""

import hashlib
import html
import json
import os
import shutil
import time
import zipfile
from typing import Dict, Iterable, List, Optional

from helix_osint import __version__, evidence, people

SCHEMA = "helix.dossier.v1"
MANIFEST = "manifest.json"
INDEX = "index.html"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _made_this_run(out_dir: str, label: str, since: float) -> List[str]:
    """Files and page folders this scan wrote, by name and time."""
    picked = []
    for name in sorted(os.listdir(out_dir)):
        path = os.path.join(out_dir, name)
        if not name.startswith(label) or name.endswith("_dossier") or name.endswith("_dossier.zip"):
            continue
        if os.path.getmtime(path) + 1 < since:
            continue
        picked.append(name)
    return picked


def _why(r: Dict) -> str:
    ev = [str(e) for e in (r.get("evidence") or [])]
    return "; ".join(ev) or "same username"


def _index(label: str, purpose: str, results: List[Dict], email_results: List[Dict],
           relationships: List[Dict], tree: Optional[Dict], record: Optional[Dict],
           files: List[Dict], who: Optional[Dict] = None, directories: Iterable[Dict] = (), email: str = "") -> str:
    esc = html.escape
    every = list(results) + list(email_results)
    found = sorted((r for r in every if r.get("found")),
                   key=lambda r: ({"HIGH": 0, "MEDIUM": 1}.get(r.get("identity_confidence"), 2),
                                  str(r.get("platform", "")).lower()))
    s = evidence.summarise(every)
    rows = "".join(
        f"<tr><td>{esc(str(r.get('platform', '')))}</td>"
        f"<td><span class='g g{esc(r.get('identity_confidence') or 'LOW')}'>"
        f"{esc(r.get('identity_confidence') or 'LOW')}</span></td>"
        f"<td>{esc(_why(r))}</td><td class='u'>{esc(str(r.get('url', '')))}</td></tr>"
        for r in found) or "<tr><td colspan='4'>No account found.</td></tr>"
    reasons = "".join(f"<li>{esc(k)}: {v}</li>" for k, v in
                      sorted(s.get("unanswered_by_reason", {}).items(), key=lambda kv: -kv[1]))
    rels = "".join(f"<li>{esc(e.get('relation', ''))} {esc(str(e.get('target', '')))} "
                   f"({esc(e.get('confidence', ''))}, via "
                   f"{esc('; '.join(x.get('platform', '') for x in e.get('sources', [])))})</li>"
                   for e in relationships or [])
    tree_html = ""
    if tree and (tree.get("handles") or tree.get("emails")):
        from helix_osint.tree import lines
        tree_html = f"<h2>Identity tree</h2><pre>{esc(chr(10).join(lines(tree)))}</pre>"
    rec_html = ""
    if record:
        rec_html = (f"<h2>Sealed record</h2><p>Fingerprint <code>{esc(record.get('fingerprint', ''))}"
                    f"</code>. Check it with <code>helix-osint --verify-evidence</code>.</p>")
    file_rows = "".join(f"<tr><td>{esc(f['path'])}</td><td>{f['bytes']}</td>"
                        f"<td class='u'>{esc(f['sha256'])}</td></tr>" for f in files)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'">
<title>Helix dossier: {esc(label)}</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;margin:0 auto;max-width:960px;padding:24px;color:#1b1f24;background:#fff}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:17px;margin:28px 0 8px}}
table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #e3e6ea;padding:6px 8px;text-align:left;vertical-align:top}}
.u{{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}} code{{font-size:13px}}
h3{{font-size:15px;margin:12px 0 2px}} .url{{font-size:12px;word-break:break-all}} .note{{color:#5b6470}} .but{{color:#b3261e}} .sure,.maybe{{font-weight:600}}
.g{{font-weight:600}} .gHIGH{{color:#0a7d33}} .gMEDIUM{{color:#1f5fb4}} .gLOW{{color:#5b6470}}
pre{{background:#f5f6f8;padding:12px;overflow:auto;font-size:13px}} .m{{color:#5b6470}}
@media (prefers-color-scheme:dark){{body{{background:#121417;color:#e6e8eb}} td,th{{border-color:#2a2f36}} pre{{background:#1b1f24}} .m,.gLOW{{color:#9aa3ad}}}}
</style></head><body>
<h1>Helix dossier: {esc(label)}</h1>
<p class="m">Helix {esc(__version__)}. Made {esc(evidence.utc_now())}. Purpose: {esc(purpose)}.</p>
<p>{s.get('attempted', 0)} sites asked, {s.get('answered', 0)} answered, {s.get('found', 0)} account(s) found,
{s.get('unanswered', 0)} with no clear answer. Every account below was re-checked against made-up names.
The grade says how strongly it is tied to the other accounts: LOW is the same username only.</p>
{people.to_html(who, directories, "", email)}
<h2>Accounts and why they are tied</h2>
<table><tr><th>Site</th><th>Grade</th><th>Why</th><th>Address</th></tr>{rows}</table>
{('<h2>No clear answer, by reason</h2><ul>' + reasons + '</ul>') if reasons else ''}
{('<h2>Relationships declared on the profiles</h2><ul>' + rels + '</ul>') if rels else ''}
{tree_html}
{rec_html}
<h2>Files in this dossier</h2>
<p class="m">The manifest lists these with their SHA-256. Check the whole dossier with
<code>helix-osint --verify-dossier</code>.</p>
<table><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr>{file_rows}</table>
</body></html>
"""


def _walk(folder: str) -> Iterable[str]:
    for root, _dirs, names in os.walk(folder):
        for n in sorted(names):
            yield os.path.relpath(os.path.join(root, n), folder).replace(os.sep, "/")


def build(out_dir: str, label: str, since: float, purpose: str, results: List[Dict],
          email_results: List[Dict], relationships: List[Dict], tree: Optional[Dict],
          record: Optional[Dict], who: Optional[Dict] = None, directories: Iterable[Dict] = (),
          email: str = "") -> Dict:
    """Make <label>_dossier/ and <label>_dossier.zip in out_dir; return their
    paths and the manifest's SHA-256."""
    folder = os.path.join(out_dir, f"{label}_dossier")
    if os.path.exists(folder):
        shutil.rmtree(folder)
    os.makedirs(folder)
    for name in _made_this_run(out_dir, label, since):
        src = os.path.join(out_dir, name)
        (shutil.copytree if os.path.isdir(src) else shutil.copy2)(src, os.path.join(folder, name))

    def listing() -> List[Dict]:
        return [{"path": p, "bytes": os.path.getsize(os.path.join(folder, p)),
                 "sha256": _sha256(os.path.join(folder, p))}
                for p in _walk(folder) if p not in (MANIFEST, INDEX)]

    files = listing()
    with open(os.path.join(folder, INDEX), "w", encoding="utf-8") as f:
        f.write(_index(label, purpose, results, email_results, relationships, tree, record, files,
                       who, directories, email))
    files = listing() + [{"path": INDEX, "bytes": os.path.getsize(os.path.join(folder, INDEX)),
                          "sha256": _sha256(os.path.join(folder, INDEX))}]
    manifest = {"schema": SCHEMA, "tool": {"name": "Helix", "version": __version__},
                "label": label, "made_utc": evidence.utc_now(),
                "purpose": evidence.one_line(purpose) or evidence.PURPOSE_NOT_STATED,
                "record_fingerprint": (record or {}).get("fingerprint"),
                "files": sorted(files, key=lambda x: x["path"])}
    mpath = os.path.join(folder, MANIFEST)
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1, ensure_ascii=False)
    zpath = folder + ".zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for p in _walk(folder):
            z.write(os.path.join(folder, p), f"{label}_dossier/{p}")
    return {"folder": folder, "zip": zpath, "manifest_sha256": _sha256(mpath),
            "files": len(manifest["files"])}


def _read(path: str):
    """(manifest, {relative path: bytes reader}) for a dossier folder or zip."""
    if os.path.isdir(path):
        def open_file(p):
            with open(os.path.join(path, p), "rb") as f:
                return f.read()
        names = set(_walk(path))
    else:
        z = zipfile.ZipFile(path)
        prefix = z.namelist()[0].split("/", 1)[0] + "/" if z.namelist() else ""
        names = {n[len(prefix):] for n in z.namelist() if n.startswith(prefix) and not n.endswith("/")}

        def open_file(p):
            return z.read(prefix + p)
    if MANIFEST not in names:
        raise ValueError("no manifest.json: not a Helix dossier")
    return json.loads(open_file(MANIFEST).decode("utf-8")), names, open_file


def verify(path: str) -> List[str]:
    """Problems with a dossier; [] when every file matches the manifest."""
    try:
        manifest, names, open_file = _read(path)
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as e:
        return [str(e)]
    if manifest.get("schema") != SCHEMA:
        return ["not a Helix dossier manifest"]
    problems = []
    listed = {f["path"]: f for f in manifest.get("files", [])}
    for p, f in sorted(listed.items()):
        if p not in names:
            problems.append(f"missing: {p}")
        elif hashlib.sha256(open_file(p)).hexdigest() != f["sha256"]:
            problems.append(f"changed: {p}")
    for p in sorted(names - set(listed) - {MANIFEST}):
        problems.append(f"not in the manifest: {p}")
    for p in sorted(listed):
        if p.endswith("_evidence.json") and p in names:
            ev = json.loads(open_file(p).decode("utf-8"))
            sp = p[:-len("_evidence.json")] + "_sites.json"
            sites = json.loads(open_file(sp).decode("utf-8")) if sp in names else None
            problems += [f"{p}: {x}" for x in evidence.verify(ev, sites)]
    return problems


def main(path: str) -> int:
    problems = verify(path)
    for p in problems:
        print(f"FAIL: {p}")
    if not problems:
        manifest, _n, open_file = _read(path)
        digest = hashlib.sha256(open_file(MANIFEST)).hexdigest()
        print(f"OK: every file in the dossier matches its manifest "
              f"({len(manifest['files'])} files, manifest SHA-256 {digest})")
    return 1 if problems else 0
