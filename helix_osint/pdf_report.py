import html as _html_esc
import re
"""
Helix: the report to keep or print.
Who the accounts probably belong to comes first, then every account. PDF with
weasyprint (optional)
or falls back to a standalone HTML report if weasyprint not installed.
"""
import os
from datetime import datetime
from typing import List, Dict
from helix_osint import __version__, evidence, people

try:
    from weasyprint import HTML as WP_HTML
    HAS_WEASYPRINT = True
except ImportError:
    HAS_WEASYPRINT = False


def _tag(text: str, tone: str = "") -> str:
    return f'<span class="tag {tone}">{_html_esc.escape(str(text))}</span>'


_TONE = {"high": "good", "medium": "mid"}


def _confidence_badge(conf: str) -> str:
    return _tag(conf, _TONE.get(str(conf).lower(), ""))


def _identity_cell(r: Dict) -> str:
    grade = r.get("identity_confidence") or ""
    if not grade:
        return '<span class="note">n/a</span>'
    ev = "<br>".join(_html_esc.escape(str(e)) for e in (r.get("evidence") or []))
    return _grade(grade) + (f'<br><span class="note">{ev}</span>' if ev else "")


def _source_badge(src: str) -> str:
    return _html_esc.escape(str(src))


_E = _html_esc.escape


def _grade(g: str) -> str:
    return _tag(g, _TONE.get(str(g).lower(), ""))


def _relationships_section(edges: List[Dict]) -> str:
    if not edges:
        return ""
    from helix_osint.relationships import edge_line
    rows = ""
    for e in edges:
        quotes = "<br>".join(
            f'{_E(s["platform"])}: <i>&ldquo;{_E(s["quote"])}&rdquo;</i> '
            f'<span style="color:var(--dim)">({_E(s["method"])})</span>' for s in e["sources"])
        rows += (f'<tr><td style="padding:6px 12px">{_grade(e["confidence"])}</td>'
                 f'<td style="padding:6px 12px;color:var(--text)">{_E(e["relation"].replace("_", " "))}</td>'
                 f'<td style="padding:6px 12px;color:var(--warn)">{_E(e["target"])}</td>'
                 f'<td style="padding:6px 12px;font-size:12px;color:var(--dim)">{quotes}</td></tr>\n')
    plain = "<br>".join(_E(edge_line(e)) for e in edges)
    return f"""
<div class="section">
  <div class="section-title">Relationships ({len(edges)}): declared by the subject's accounts, never inferred</div>
  <table class="data-table"><tr><th>Confidence</th><th>Relation</th><th>Target</th><th>Evidence</th></tr>{rows}</table>
  <div style="font-family:monospace;font-size:12px;color:var(--dim);margin-top:10px;line-height:1.7">{plain}</div>
</div>"""


def _breach_section(verdicts: List[Dict]) -> str:
    if not verdicts:
        return ""
    body = ""
    for v in verdicts:
        colour = "var(--bad)" if v.get("exposed") else ("var(--good)" if v.get("exposed") is False else "var(--warn)")
        body += f'<div class="intel-item" style="color:{colour}"><b>{_E(v["summary"])}</b></div>'
        for b in v.get("breaches") or []:
            body += (f'<div class="intel-item" style="padding-left:16px">{_E(b["name"])} '
                     f'<span style="color:var(--dim)">({_E(b["date"] or "date unknown")})</span>: '
                     f'{_E(", ".join(b["data_classes"]))} '
                     f'<span style="color:var(--dim)">via {_E(", ".join(b["sources"]))}</span></div>')
        checked = "; ".join(f'{s["source"]}: {s["status"]}{": " + s["detail"] if s["detail"] else ""}'
                            for s in v["sources"])
        body += (f'<div class="intel-item" style="padding-left:16px;color:var(--dim);font-size:12px">'
                 f'checked {_E(v["checked_at"])} | {_E(checked)}</div>')
    return f"""
<div class="section">
  <div class="section-title">Breach Exposure (leads: exposure confirms a leak, not identity)</div>
  {body}
</div>"""


def _darkweb_section(dw: Dict) -> str:
    blocks = dw.get("ahmia") or []
    if not blocks:
        return ""
    body = ""
    for blk in blocks:
        if blk["status"] != "ok":
            body += (f'<div class="intel-item" style="color:var(--warn)">&lsquo;{_E(blk["term"])}&rsquo;: '
                     f'not checked: {_E(blk["detail"])}</div>')
            continue
        body += (f'<div class="intel-item"><b>&lsquo;{_E(blk["term"])}&rsquo;</b>: '
                 f'{len(blk["hits"])} lead(s)</div>')
        for h in blk["hits"]:
            body += (f'<div class="intel-item" style="padding-left:16px;font-size:12px">'
                     f'<span style="color:var(--dim)">{_E(h["onion"])}</span> {_E(h["title"])}'
                     f'{" | seen " + _E(h["last_seen"]) if h["last_seen"] else ""}</div>')
    an = dw.get("analysis") or {}
    for f in an.get("findings") or []:
        body += (f'<div class="intel-item">{_grade(f["confidence"])} {_E(f["statement"])} '
                 f'<span style="color:var(--dim)">[{_E(", ".join(f["sources"]))}]</span></div>')
    return f"""
<div class="section">
  <div class="section-title">Dark-Web Leads (Ahmia): unverified</div>
  {body}
</div>"""


def _href(url) -> str:
    """An escaped link target, or '#' for anything that is not http(s)."""
    u = str(url or "")
    return _html_esc.escape(u) if re.match(r"(?i)^https?://", u) else "#"


def _email_section(email: str, email_results: List[Dict]) -> str:
    """Accounts registered to the subject's email (holehe / Gravatar)."""
    if not email or not email_results:
        return ""
    found = [r for r in email_results if r.get("found")]
    unchecked = sum(1 for r in email_results
                    if str(r.get("error") or "").startswith("not checked"))
    items = "".join(
        f'<div class="intel-item"><strong>{_html_esc.escape(str(r.get("platform", "")))}</strong> '
        f'<span style="color:var(--dim)">: {_html_esc.escape(str(r.get("url", "")))}</span></div>'
        for r in sorted(found, key=lambda x: str(x.get("platform", "")).lower()))
    if not items:
        items = '<div class="intel-item" style="color:var(--dim)">No site reported an account for this address.</div>'
    note = (f'<div class="intel-item" style="color:var(--warn)">{unchecked} site(s) not checked '
            f'(rate-limited or blocked): absence there proves nothing.</div>' if unchecked else "")
    return (f'<div class="section"><div class="section-title">Accounts registered to '
            f'{_html_esc.escape(email)} ({len(found)} of {len(email_results)} sites)</div>'
            f'{items}{note}</div>')


def _paste_section(username: str, email: str, paste: Dict) -> str:
    if not paste:
        return ""
    items = ""
    for g in paste.get("gists", [])[:15]:
        items += (f'<div class="intel-item">Gist of github.com/{_html_esc.escape(username)}: '
                  f'{_html_esc.escape(str(g.get("description", ""))[:80])}: '
                  f'{_html_esc.escape(str(g.get("url", "")))}</div>')
    for key, what in (("username_pastes", username), ("email_pastes", email)):
        for p in paste.get(key, [])[:15]:
            items += (f'<div class="intel-item">Paste mentioning {_html_esc.escape(str(what))} '
                      f'(lead): {_html_esc.escape(str(p.get("url", "")))}</div>')
    if not items:
        return ""
    return f'<div class="section"><div class="section-title">Paste Intelligence</div>{items}</div>'


def _unchecked_section(wayback: Dict, github: Dict, paste: Dict, crt: Dict) -> str:
    """Every source that could not be reached. Absence of findings from a
    source listed here proves nothing: the report must say so."""
    lines = []
    failed_wb = [p for p, w in wayback.items() if w.get("error")]
    if failed_wb:
        lines.append(f"Wayback Machine, {len(failed_wb)} profile(s): "
                     f"{wayback[failed_wb[0]]['error']}")
    if github.get("error"):
        lines.append(f"GitHub deep recon: {github['error']}")
    for src, state in (paste.get("status") or {}).items():
        if state != "ok":
            lines.append(f"Paste {src}: {state}")
    for kind, state in (crt.get("status") or {}).items():
        if state != "ok":
            lines.append(f"Certificate transparency {kind}: {state}")
    if not lines:
        return ""
    items = "".join(f'<div class="intel-item" style="color:var(--warn)">{_html_esc.escape(str(line))}</div>'
                    for line in lines)
    return (f'<div class="section"><div class="section-title">Not checked: no conclusion '
            f'can be drawn from these sources</div>{items}</div>')


def _build_html(username: str, results: List[Dict],
                email: str = "", email_results: List[Dict] = None,
                wayback_data: Dict = None, github_intel: Dict = None,
                crt_data: Dict = None, paste_data: Dict = None,
                phash_matches: List[Dict] = None,
                pivot_data: Dict = None,
                breach_verdicts: List[Dict] = None,
                darkweb: Dict = None,
                relationships: List[Dict] = None,
                scan_time: float = 0, who: Dict = None, directories: List[Dict] = None,
                address: str = "", purpose: str = "") -> str:

    found      = [r for r in results if r.get("found")]
    ts         = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Category grouping
    by_cat: Dict[str, List] = {}
    for r in found:
        by_cat.setdefault(r.get("category","other"), []).append(r)

    # Build found table rows
    rows = ""
    for cat, items in sorted(by_cat.items()):
        rows += f'<tr><td colspan="5" class="cat">{_E(str(cat).capitalize())}</td></tr>\n'
        for r in items:
            _og = _html_esc.escape(str(r.get('og_title','') or '')[:60])
            og = f'<br><span style="color:var(--dim);font-size:12px">{_og}</span>' if _og else ""
            _pn=_html_esc.escape(str(r['platform'])); _pu=_html_esc.escape(str(r['url']))
            if r.get("page_sha256"):
                og += (f'<br><span style="color:var(--dim);font-size:12px">saved page '
                       f'{_html_esc.escape(str(r.get("page_file", "")))} | sha256 '
                       f'{_html_esc.escape(str(r["page_sha256"]))}</span>')
            rows += f"""<tr>
<td>{_pn}</td>
<td>{_confidence_badge(r.get('confidence','low'))}</td>
<td>{_identity_cell(r)}</td>
<td>{_source_badge(r.get('source','builtin'))}</td>
<td class="url"><a href="{_href(r['url'])}" rel="noopener noreferrer">{_pu}</a>{og}</td>
</tr>\n"""

    # Wayback section
    wb_section = ""
    if wayback_data:
        wb_rows = ""
        for plat, wd in wayback_data.items():
            if wd.get("error"):
                continue
            plat = _html_esc.escape(str(plat))
            wb_rows += f'<tr><td style="padding:6px 12px;color:var(--text)">{plat}</td><td style="padding:6px 12px;color:var(--good)">{_html_esc.escape(str(wd.get("first_seen","?")))}</td><td style="padding:6px 12px;color:var(--dim)">{_html_esc.escape(str(wd.get("last_seen","?")))}</td><td style="padding:6px 12px;color:var(--link)">{_html_esc.escape(str(wd.get("months", wd.get("count", 0))))} month(s)</td></tr>\n'
        if wb_rows:
            wb_section = f"""
<div class="section">
  <div class="section-title">Wayback Machine</div>
  <table class="data-table"><tr><th>Platform</th><th>First Seen</th><th>Last Seen</th><th>Archived</th></tr>{wb_rows}</table>
</div>"""

    # GitHub intel section
    gh_section = ""
    if github_intel and not github_intel.get("error"):
        gh_items = ""
        if github_intel.get("emails"):
            gh_items += f'<div class="intel-item"><span class="intel-label">Extracted emails:</span> {_html_esc.escape(", ".join(github_intel["emails"]))}</div>'
        if github_intel.get("orgs"):
            gh_items += f'<div class="intel-item"><span class="intel-label">Organizations:</span> {_html_esc.escape(", ".join(o["name"] for o in github_intel["orgs"]))}</div>'
        if github_intel.get("timezone",{}).get("timezone"):
            tz = github_intel["timezone"]
            gh_items += f'<div class="intel-item"><span class="intel-label">Inferred timezone:</span> {_html_esc.escape(str(tz["timezone"]))} (conf: {_html_esc.escape(str(tz.get("confidence","?")))})</div>'
        if github_intel.get("npm_packages"):
            gh_items += f'<div class="intel-item"><span class="intel-label">npm packages:</span> {_html_esc.escape(", ".join(str(p["name"]) for p in github_intel["npm_packages"]))}</div>'
        if gh_items:
            gh = next((r for r in results if r.get("platform") == "GitHub" and r.get("found")), {})
            grade = gh.get("identity_confidence") or "LOW"
            note = ("" if grade in ("HIGH", "MEDIUM") else
                    '<div class="intel-item" style="color:var(--warn)">This GitHub account is only a username '
                    'match (identity LOW): these facts may describe someone else.</div>')
            gh_section = (f'<div class="section"><div class="section-title">GitHub Deep Recon: '
                          f'github.com/{_html_esc.escape(username)} (identity {grade})</div>{note}{gh_items}</div>')

    # pHash section
    ph_section = ""
    if phash_matches:
        ph_rows = ""
        for m in phash_matches[:20]:
            icon = "=" if m.get("match_type") == "exact" else "~"
            ph_rows += (f'<div class="intel-item">{icon} <strong>{_html_esc.escape(str(m["platform_a"]))}</strong> <-> '
                        f'<strong>{_html_esc.escape(str(m["platform_b"]))}</strong>: '
                        f'{_html_esc.escape(str(m.get("confidence","?")))}</div>')
        ph_section = f'<div class="section"><div class="section-title">Avatar Hash Matches</div>{ph_rows}</div>'

    # CRT section
    crt_section = ""
    if crt_data and (crt_data.get("all_domains") or crt_data.get("status")):
        crt_rows = ""
        if crt_data.get("email_domains"):
            crt_rows += (f'<div class="intel-item"><span class="intel-label">On certificates listing '
                     f'{_html_esc.escape(email or "")}:</span> '
                     f'{_html_esc.escape(", ".join(crt_data["email_domains"]))}</div>')
        if crt_data.get("named_domains"):
            crt_rows += (f'<div class="intel-item"><span class="intel-label">Named after the username '
                     f'(leads: anyone can register a name):</span> '
                     f'{_html_esc.escape(", ".join(crt_data["named_domains"][:30]))}</div>')
        for kind, state in (crt_data.get("status") or {}).items():
            if state != "ok":
                crt_rows += f'<div class="intel-item" style="color:var(--warn)">{_html_esc.escape(kind)}: {_html_esc.escape(state)}</div>'
        if crt_rows:
            crt_section = f'<div class="section"><div class="section-title">Certificate Transparency</div>{crt_rows}</div>'

    email_section = _email_section(email, email_results or [])
    paste_section = _paste_section(username, email, paste_data or {})
    unchecked_section = _unchecked_section(wayback_data or {}, github_intel or {},
                                           paste_data or {}, crt_data or {})
    rel_section = _relationships_section(relationships or [])
    breach_section = _breach_section(breach_verdicts or [])
    dw_section = _darkweb_section(darkweb or {})

    email_line = (f'<p class="meta">Email: {_html_esc.escape(email)}</p>' if email else "")

    groups = people.real_groups(who)
    strong = sum(1 for r in found if r.get("identity_confidence") in ("HIGH", "MEDIUM"))
    gaps = evidence.summarise(results)["unanswered"] if results else 0
    title = _E("@" + username if username else email or "")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Helix Report: {_html_esc.escape(username or email or "")}</title>
<style>
  :root {{ --bg: #ffffff; --text: #1b1f24; --dim: #57606a; --line: #d8dde3; --panel: #f6f7f9; --good: #0a7d33; --mid: #1f5fb4;
    --warn: #8a5a00; --bad: #b3261e; --link: #1f5fb4; }}
  @media screen and (prefers-color-scheme: dark) {{ :root {{ --bg: #121417; --text: #e6e8eb; --dim: #a0a9b4; --line: #2d333b;
    --panel: #1a1e23; --good: #5bd07f; --mid: #7fb0ff; --warn: #e0b04a; --bad: #ff8a80; --link: #7fb0ff; }} }}
  * {{ box-sizing: border-box; }}
  @page {{ size: A4; margin: 16mm 14mm; }}
  body {{ margin: 0 auto; max-width: 1000px; padding: 28px 20px; background: var(--bg); color: var(--text);
    font: 14px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", sans-serif; }}
  @media print {{ body {{ padding: 0; font-size: 11px; }} }}
  h1 {{ font-size: 24px; margin: 0; }} h2, .section-title {{ font-size: 17px; font-weight: 600; margin: 28px 0 8px; }}
  h3 {{ font-size: 15px; margin: 0 0 2px; }} p {{ margin: 4px 0; }} ul {{ margin: 4px 0 12px 20px; padding: 0; }}
  h2, h3, .section-title {{ break-after: avoid; }} tr, .intel-item, .stat {{ break-inside: avoid; }}
  .meta, .note {{ color: var(--dim); font-size: 13px; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 8px 32px; margin: 18px 0 0; padding: 12px 0; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); }}
  .stat b {{ font-size: 20px; margin-right: 6px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 6px 0 10px; }}
  th, td {{ text-align: left; vertical-align: top; padding: 6px 10px 6px 0; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }}
  th {{ color: var(--dim); font-weight: 600; font-size: 12px; }} td.cat {{ padding-top: 14px; font-weight: 600; }}
  .url {{ font-size: 12px; }} a {{ color: var(--link); }}
  .person {{ border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px; margin: 10px 0; }}
  .sure {{ color: var(--good); font-weight: 600; }} .maybe {{ color: var(--warn); font-weight: 600; }} .said {{ font-style: italic; }} .but {{ color: var(--bad); }}
  .tag {{ font-size: 12px; font-weight: 600; color: var(--dim); }} .tag.good {{ color: var(--good); }} .tag.mid {{ color: var(--mid); }}
  .intel-item {{ margin: 0; padding: 5px 0; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }}
  .intel-label {{ color: var(--dim); }}
  .footer {{ margin-top: 32px; padding-top: 10px; border-top: 1px solid var(--line); color: var(--dim); font-size: 12px; }}
</style>
</head>
<body>

<h1>{title}</h1>
<p class="meta">Helix report, made {ts}. {len(results):,} sites asked in {scan_time:.0f} s.</p>
{email_line}
<p class="meta">Purpose: {_E(purpose or evidence.PURPOSE_NOT_STATED)}</p>

<div class="stats">
  <div class="stat"><b>{len(found):,}</b>accounts found</div>
  <div class="stat"><b>{len(groups):,}</b>group{"" if len(groups) == 1 else "s"} tied to one person</div>
  <div class="stat"><b>{strong:,}</b>graded HIGH or MEDIUM</div>
  <div class="stat"><b>{gaps:,}</b>sites with no clear answer</div>
</div>

{people.to_html(who, directories or [], address, email or "")}

<div class="section">
  <div class="section-title">Every account found ({len(found)})</div>
  <p class="note">Each one was asked for again and checked against made-up names. The grade says how strongly it is tied to
  the other accounts: LOW means only the username is the same.</p>
  <table class="data-table">
    <tr><th>Site</th><th>Detection</th><th>Same person?</th><th>Database</th><th>Address</th></tr>
    {rows}
  </table>
</div>

{wb_section}
{gh_section}
{ph_section}
{email_section}
{crt_section}
{paste_section}
{rel_section}
{breach_section}
{dw_section}
{unchecked_section}

<div class="footer">Helix {__version__}, github.com/thalha-a9/helix. For lawful research only. An account on a site that gave
no clear answer is not listed here.</div>

</body>
</html>"""
    return html


def generate_pdf_report(username: str, results: List[Dict],
                         output_dir: str,
                         email: str = "",
                         email_results: List[Dict] = None,
                         wayback_data: Dict = None,
                         github_intel: Dict = None,
                         crt_data: Dict = None,
                         paste_data: Dict = None,
                         phash_matches: List[Dict] = None,
                         pivot_data: Dict = None,
                         breach_verdicts: List[Dict] = None,
                         darkweb: Dict = None,
                         relationships: List[Dict] = None,
                         scan_time: float = 0, who: Dict = None,
                         directories: List[Dict] = None, address: str = "",
                         purpose: str = "") -> Dict[str, str]:
    """
    Generate PDF (if weasyprint installed) and HTML investigation report.
    Returns {"html": path, "pdf": path or None}
    """
    html_content = _build_html(
        username=username, results=results, email=email,
        email_results=email_results or [],
        wayback_data=wayback_data or {},
        github_intel=github_intel or {},
        crt_data=crt_data or {},
        paste_data=paste_data or {},
        phash_matches=phash_matches or [],
        pivot_data=pivot_data or {},
        breach_verdicts=breach_verdicts or [],
        darkweb=darkweb or {},
        relationships=relationships or [],
        scan_time=scan_time, who=who, directories=directories, address=address, purpose=purpose,
    )

    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Email-only scans have no username; name the files after the address.
    base  = username or (email or "scan").replace("@", "_at_")
    label = base.replace(".", "_").replace(" ", "_")
    html_path = os.path.join(output_dir, f"{label}_report_{ts}.html")
    pdf_path  = None

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    if HAS_WEASYPRINT:
        try:
            pdf_path = os.path.join(output_dir, f"{label}_report_{ts}.pdf")
            WP_HTML(string=html_content, base_url=output_dir).write_pdf(pdf_path)
        except Exception:
            pdf_path = None

    return {"html": html_path, "pdf": pdf_path}
