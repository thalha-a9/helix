import base64
import re

from helix_osint.graph import generate_graph


def _render(tmp_path):
    path = tmp_path / "g.html"
    generate_graph(username="janeroe", results=[
        {"platform": "GitHub", "url": "https://github.com/janeroe", "category": "dev",
         "color": "#fff", "found": True, "confidence": "high", "bio_links": {},
         "source": "builtin"},
    ], output_path=str(path))
    return path.read_text(encoding="utf-8")


def test_the_page_loads_nothing_from_anywhere(tmp_path):
    """Opening a report contacts nobody: the drawing library is inside it."""
    html = _render(tmp_path)
    assert not re.search(r'<script[^>]+src=', html)
    assert not re.search(r'<link[^>]+href=', html)
    assert not re.search(r'url\(\s*["\']?https?:', html)
    assert "https://d3js.org v7.8.5" in html                     # D3 is inline
    assert "default-src 'none'" in html                          # and the page says so


def test_the_bundled_d3_is_the_published_file(monkeypatch, tmp_path):
    import helix_osint.graph as g
    raw = g.D3_FILE.read_bytes()
    assert "sha512-" + base64.b64encode(__import__("hashlib").sha512(raw).digest()).decode() == g.D3_SHA512
    assert g.D3_SHA512 == "sha512-M7nHCiNUOwFt6Us3r8alutZLm9qMt4s9951uo8jqO4UwJ1hziseL6O3ndFyigx6+LREfZqnhHxYjKRJ8ZQ69DQ=="
    assert (g.DATA / "d3-LICENSE.txt").read_text().startswith("Copyright 2010-2023 Mike Bostock")
    # A changed copy is refused rather than put into a report.
    bad = tmp_path / "d3.js"
    bad.write_bytes(raw + b"//")
    monkeypatch.setattr(g, "D3_FILE", bad)
    import pytest as _pytest
    with _pytest.raises(RuntimeError):
        _render(tmp_path)


def test_placeholders_are_filled_once(tmp_path):
    from helix_osint.graph import _fill
    assert _fill("a __X__ b __Y__", {"X": "__Y__", "Y": "y"}) == "a __Y__ b y"


def test_accounts_carry_their_dates_grades_and_why(tmp_path):
    import json
    path = tmp_path / "g.html"
    acc = lambda p, **kw: {"platform": p, "url": f"https://{p.lower()}.example/jane", "category": "dev",
                           "color": "#fff", "found": True, "bio_links": {}, "source": "builtin", **kw}
    generate_graph(username="jane", results=[
        acc("GitHub", account_made="2013-04-05", first_archived="2014-01-01",
            identity_confidence="HIGH", evidence=["same avatar as GitLab"]),
        acc("GitLab", identity_confidence="MEDIUM"), acc("Steam", identity_confidence="LOW"),
    ], output_path=str(path), agreement={"pairs": [
        {"a": "GitHub", "b": "GitLab", "agrees": ["same name (Jane Roe)"], "disagrees": [], "verdict": "tied"},
        {"a": "GitHub", "b": "Steam", "agrees": [], "disagrees": ["different names (Jane Roe; Ivan)"],
         "verdict": "probably different people"},
        {"a": "GitLab", "b": "Steam", "agrees": [], "disagrees": ["different pictures"],
         "verdict": "one weak difference"}]})
    html = path.read_text(encoding="utf-8")
    nodes = json.loads(html.split("const NODES=")[1].split(";\n")[0])
    links = json.loads(html.split("const LINKS=")[1].split(";\n")[0])
    gh = next(n for n in nodes if n["label"] == "GitHub")
    assert gh["made"] == "2013-04-05" and gh["archived"] == "2014-01-01"
    assert gh["evidence"] == ["same avatar as GitLab"] and gh["kind"]
    ids = {n["label"]: n["id"] for n in nodes}
    pairs = {(l["type"], tuple(sorted((l["source"], l["target"])))): l for l in links}
    agree = pairs[("agree", tuple(sorted((ids["GitHub"], ids["GitLab"]))))]
    assert agree["why"] == ["agree: same name (Jane Roe)"]
    differ = pairs[("differ", tuple(sorted((ids["GitHub"], ids["Steam"]))))]
    assert differ["verdict"] == "probably different people"
    # A weak difference alone draws no line.
    assert not any(tuple(sorted((ids["GitLab"], ids["Steam"]))) == k[1] for k in pairs)


def test_the_page_offers_layouts_a_list_and_exports(tmp_path):
    html = _render(tmp_path)
    for layout in ("force", "grade", "kind", "time"):
        assert f'data-layout="{layout}"' in html
    for kind in ("png", "svg", "gexf", "graphml", "json"):
        assert f'data-export="{kind}"' in html
    assert 'id="btn-list"' in html and "function buildList(" in html
    assert 'id="btn-theme"' in html and '[data-theme="light"]' in html
    # Values from scanned pages are set as text, never as markup.
    script = html.split("const NODES=")[1]
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script


def test_profile_text_cannot_close_the_graph_script(tmp_path):
    """og:title comes from the scanned page, it must not break out of <script>."""
    import json as _json
    import os as _os
    from helix_osint.graph import generate_graph as _gen
    evil = "</script><script>alert(1)</script> & <!--"
    r = [{"platform": "X", "url": "https://x.com/a", "category": "social", "color": "#fff",
          "found": True, "og_title": evil}]
    out = _os.path.join(tmp_path, "g.html")
    _gen("a", r, out)
    page = open(out).read()
    assert "<script>alert" not in page and "<!--" not in page.split("const NODES=")[1]
    nodes = _json.loads(page.split("const NODES=")[1].split(";\n")[0])
    assert any(n.get("og_title") == evil for n in nodes)        # data survives intact


def test_graph_fits_large_layouts_to_the_window(tmp_path):
    """Live: an 83-node graph settled wider than the window (nodes off-screen)."""
    import os as _os
    from helix_osint.graph import generate_graph as _gen
    out = _os.path.join(tmp_path, "g.html")
    _gen("a", [], out)
    page = open(out).read()
    assert "function fitView(" in page and 'sim.on("end"' in page
    assert "function resetZoom(){fitView(500);}" in page


def test_username_and_email_are_escaped_in_the_graph_page(tmp_path):
    from helix_osint.graph import generate_graph
    out = tmp_path / "g.html"
    generate_graph(username="<b>x</b>", results=[], output_path=str(out), email="<i>@y.z")
    page = out.read_text()
    assert "<b>x</b>" not in page and "<i>@y.z" not in page
    assert "&lt;b&gt;x&lt;/b&gt;" in page


# One meaning of confidence, and no red "Errors"

def _graph(tmp_path, results):
    path = tmp_path / "g.html"
    generate_graph(username="janeroe", results=results, output_path=str(path))
    return path.read_text(encoding="utf-8")


def _acc(platform, **kw):
    return {"platform": platform, "url": f"https://{platform.lower()}.example/janeroe", "category": "dev",
            "color": "#fff", "found": True, "bio_links": {}, "source": "builtin", **kw}


def test_the_graph_grades_accounts_like_the_web_page_and_the_report(tmp_path):
    """Found on a real scan: the page showed "Same person? LOW" for two
    accounts and the graph showed "High (OG verified) 2" for the same two.
    The graph counted how sure Helix was of the page; everything else says
    how strongly the account is tied to the others."""
    import json
    html = _graph(tmp_path, [
        _acc("PageVerified", confidence="high", identity_confidence="LOW"),      # the page was verified, the person was not
        _acc("Corroborated", confidence="medium", identity_confidence="HIGH"),
        _acc("Partly", confidence="low", identity_confidence="MEDIUM"),
        _acc("Ungraded", confidence="high"),
    ])
    assert "OG verified" not in html and "Same person?" in html
    panel = html.split('<div class="sp-title">Same person?</div>', 1)[1].split("</div>\n    </div>", 1)[0]
    counts = re.findall(r'</div>(High|Medium|Low)</div><span[^>]*>(\d+)</span>', panel)
    assert counts == [("High", "1"), ("Medium", "1"), ("Low", "2")]
    nodes = json.loads(re.search(r"const NODES\s*=\s*(\[.*?\]);", html, re.S).group(1))
    grades = {n["label"]: n["confidence"] for n in nodes if n.get("type") == "platform"}
    assert grades == {"PageVerified": "low", "Corroborated": "high", "Partly": "medium", "Ungraded": "low"}


def test_sites_without_a_clear_answer_are_grey_not_red_errors(tmp_path):
    html = _graph(tmp_path, [
        _acc("Found", identity_confidence="LOW"),
        {**_acc("Clean"), "found": False, "error": None, "status_code": 404},
        {**_acc("Timeout"), "found": False, "error": "timeout"},
        {**_acc("Refused"), "found": False, "error": None, "status_code": 403},
    ])
    assert ">Errors<" not in html
    assert '<div class="stat-box grey"><div class="sv">2</div><div class="sl">No clear answer</div></div>' in html
    assert ".stat-box.grey .sv{color:var(--dim);}" in html


def test_the_checked_count_says_when_sites_were_left_out(tmp_path):
    path = tmp_path / "g.html"
    results = [_acc("Found", identity_confidence="LOW")] * 54
    generate_graph(username="janeroe", results=results, output_path=str(path), left_out=2)
    html = path.read_text(encoding="utf-8")
    assert '>54</div><div class="sl">Checked (2 left out)</div>' in html
    assert '<div class="sl">Checked</div>' in _graph(tmp_path, results)
