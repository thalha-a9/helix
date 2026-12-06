"""
--dossier: one folder and zip with everything a scan made, an index of why
each account is tied to the others, and a manifest of SHA-256 hashes that
--verify-dossier checks, together with the sealed record.
"""

import json
import os
import zipfile

import pytest

from helix_osint import cli as helix
from helix_osint import dossier, leftout

from test_cli_intel import _args, site      # noqa: F401  (fixture)


@pytest.fixture
def scan(site, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(leftout, "load", lambda: set())
    monkeypatch.setattr(helix, "PLATFORMS", {"Exampleweb": {
        "url": site + "/u/{username}", "method": "status_code", "found": [200],
        "category": "social", "color": "#fff"}})
    import helix_osint.checker as ck
    monkeypatch.setattr(ck, "CONTROL_RETRY_DELAY", 0)

    async def run():
        args = _args(tmp_path, email=None, breach=False, darkweb=False, report=False,
                     format="json", no_control=False, controls=3, dossier=True,
                     record_attempt=False, save_pages=False, purpose="my own accounts")
        # what main() does for --dossier
        args.record_attempt = args.save_pages = args.report = True
        args.format = "all"
        await helix.run(args)
        return os.path.join(tmp_path, "results", "janeroe")
    return run


@pytest.mark.asyncio
async def test_a_dossier_holds_everything_and_checks_out(scan, capsys):
    out = await scan()
    printed = capsys.readouterr().out
    folder, zpath = os.path.join(out, "janeroe_dossier"), os.path.join(out, "janeroe_dossier.zip")
    assert os.path.isdir(folder) and os.path.isfile(zpath)
    assert "Dossier  ->" in printed and "Manifest SHA-256" in printed
    names = set(os.listdir(folder))
    assert {"manifest.json", "index.html", "janeroe_evidence.json", "janeroe_sites.json",
            "janeroe_pages"} <= names
    assert any(n.endswith("_graph.html") for n in names)
    manifest = json.load(open(os.path.join(folder, "manifest.json")))
    assert manifest["schema"] == "helix.dossier.v1" and manifest["purpose"] == "my own accounts"
    assert manifest["record_fingerprint"]
    page = open(os.path.join(folder, "index.html"), encoding="utf-8").read()
    assert "Exampleweb" in page and "same username" in page and "<script" not in page
    assert dossier.verify(folder) == [] and dossier.verify(zpath) == []


@pytest.mark.asyncio
async def test_any_change_to_a_dossier_is_found(scan, tmp_path):
    out = await scan()
    folder = os.path.join(out, "janeroe_dossier")
    with open(os.path.join(folder, "janeroe_sites.json"), "a", encoding="utf-8") as f:
        f.write(" ")
    assert "changed: janeroe_sites.json" in dossier.verify(folder)
    os.remove(os.path.join(folder, "index.html"))
    assert "missing: index.html" in dossier.verify(folder)
    open(os.path.join(folder, "extra.txt"), "w").write("x")
    assert "not in the manifest: extra.txt" in dossier.verify(folder)

    # A zip whose sealed record was edited fails on the record too.
    zpath = os.path.join(out, "janeroe_dossier.zip")
    tampered = os.path.join(tmp_path, "t.zip")
    with zipfile.ZipFile(zpath) as src, zipfile.ZipFile(tampered, "w") as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename.endswith("janeroe_evidence.json"):
                ev = json.loads(data)
                ev["found"] = []
                data = json.dumps(ev).encode()
            dst.writestr(item, data)
    problems = dossier.verify(tampered)
    assert "changed: janeroe_evidence.json" in problems
    assert any("fingerprint does not match" in p for p in problems)


def test_verify_says_ok_or_fail(tmp_path, capsys):
    assert dossier.main(str(tmp_path)) == 1
    assert "not a Helix dossier" in capsys.readouterr().out
