"""
Helix: the graph page.

One self-contained HTML file: the data, the page and the drawing library
(D3 7.8.5, shipped with Helix in helix_osint/data and checked against its
published SHA-512) are all inside it, so the page works offline and opening
it contacts nobody. The page draws on a canvas, so it stays quick with
hundreds of accounts, and offers four layouts (links, by grade, by kind, on
a time line), a list view of the same data for keyboards and screen readers,
and export to PNG, SVG, GEXF, GraphML and JSON.

Every string that came from a scanned site goes into the page as JSON data
(escaped so it cannot close the script) and is set as text, never as markup.
"""
import base64
import hashlib
import json
import html as _html
import re
from datetime import datetime
from pathlib import Path
from helix_osint.platforms import CATEGORY_META

DATA = Path(__file__).parent / "data"
D3_FILE = DATA / "d3-7.8.5.min.js"
# sha512 of d3@7.8.5/dist/d3.min.js as published on npm
D3_SHA512 = "sha512-M7nHCiNUOwFt6Us3r8alutZLm9qMt4s9951uo8jqO4UwJ1hziseL6O3ndFyigx6+LREfZqnhHxYjKRJ8ZQ69DQ=="
TEMPLATE = DATA / "graph.html"


def _d3() -> str:
    """The bundled D3, refused if it is not the published file."""
    raw = D3_FILE.read_bytes()
    got = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
    if got != D3_SHA512:
        raise RuntimeError(f"{D3_FILE} is not the published D3 7.8.5 (digest {got[:24]}...)")
    return raw.decode("utf-8")


def _fill(template: str, values: dict) -> str:
    """Put each __NAME__ in place in one pass: text inserted is never read
    again, so a value that contains __NAME__ cannot pull in another one."""
    return re.sub(r"__([A-Z0-9]+)__", lambda m: values.get(m.group(1), m.group(0)), template)


# Breach nodes per identifier before the rest collapse into one summary node:
# a widely leaked address has hundreds, which would bury the profile graph.
GRAPH_BREACH_NODES = 12


def _script_json(obj):
    """JSON safe to inline in <script>: profile text like "</script>" from a
    scanned page must not be able to close the block and inject markup."""
    s=json.dumps(obj, default=lambda o: int(o) if hasattr(o,'item') else str(o))
    return (s.replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
             .replace("\u2028","\\u2028").replace("\u2029","\\u2029"))


def _build_cross_links(found, node_id_by_platform, username):
    cross_links = []
    for r in found:
        bio_links = r.get("bio_links", {})
        src_id = node_id_by_platform.get(r["platform"])
        if src_id is None: continue
        for bio_key, bio_handle in bio_links.items():
            if bio_handle.lower() not in (username.lower(), username.lower().replace("_","")):
                continue
            target_plat = next((r2["platform"] for r2 in found
                if bio_key.lower() in r2["platform"].lower()), None)
            if target_plat:
                tgt_id = node_id_by_platform.get(target_plat)
                if tgt_id is not None and src_id != tgt_id:
                    pair = tuple(sorted([src_id, tgt_id]))
                    if not any(tuple(sorted([c["source"],c["target"]]))==pair for c in cross_links):
                        cross_links.append({"source":src_id,"target":tgt_id,"type":"cross_link","via":bio_key})
    return cross_links


def generate_graph(username, results, output_path,
                   email=None, email_results=None,
                   pivot_data=None, phash_matches=None,
                   relationships=None, breach_verdicts=None, darkweb=None, left_out=0,
                   agreement=None, who=None):

    found        = [r for r in results if r.get("found")]
    not_found    = [r for r in results if not r.get("found") and not r.get("error")]
    # Sites that gave no clear answer, counted as everywhere else in Helix.
    from helix_osint.evidence import summarise as _summarise
    unanswered_cnt = _summarise(results)["unanswered"]

    def grade(r):
        """One meaning of confidence everywhere: how strongly the account is
        tied to the other accounts found (HIGH, MEDIUM, LOW). A username
        match alone is LOW, also where the page itself was verified."""
        return (r.get("identity_confidence") or "LOW").lower()
    email_found  = [r for r in (email_results or []) if r.get("found")]

    from helix_osint import people as _people
    groups = _people.real_groups(who)
    group_of = _people.person_of(who)
    alone = {p["accounts"][0]["platform"]: _people.headline(p) for p in (who or {}).get("people", [])
             if len(p["accounts"]) == 1}

    def said(r):
        """What the profile says about its owner, for the details panel."""
        p = r.get("profile") or {}
        return {k: p[k] for k in ("name", "bio", "place", "links", "email") if p.get(k)}

    nodes=[]; links=[]; node_id_by_platform={}
    nid=0

    # Root: username
    nodes.append({"id":0,"label":f"@{username}","type":"target","category":"target",
                  "color":"#ffffff","url":"","size":30,"root_type":"username"})
    nid=1

    # Root: email
    email_root_id=None
    if email:
        nodes.append({"id":nid,"label":email,"type":"target","category":"target",
                      "color":"#fbbf24","url":"","size":22,"root_type":"email"})
        email_root_id=nid; nid+=1
        # Same subject: keep the two roots together even when one has no hits.
        links.append({"source":0,"target":email_root_id,"type":"email_also"})

    # Category nodes
    cats_found = list({r["category"] for r in found})
    cats_email = list({r["category"] for r in email_found})
    all_cats   = list(set(cats_found+cats_email))
    cat_ids    = {}
    for cat in all_cats:
        meta = CATEGORY_META.get(cat,{"label":cat,"node_color":"#94a3b8"})
        nodes.append({"id":nid,"label":meta["label"],"type":"category","category":cat,
                      "color":meta["node_color"],"url":"","size":18})
        if cat in cats_found:
            links.append({"source":0,"target":nid,"type":"category"})
        if email_root_id and cat in cats_email:
            links.append({"source":email_root_id,"target":nid,"type":"category"})
        cat_ids[cat]=nid; nid+=1

    # Platform nodes
    for r in found:
        nodes.append({"id":nid,"label":r["platform"],"type":"platform",
                      "category":r["category"],"color":r["color"],"url":r["url"],
                      "size":12,"confidence":grade(r),
                      "source":r.get("source","builtin"),"og_title":r.get("og_title",""),
                      "phash":bool(r.get("phash","")),
                      "kind":CATEGORY_META.get(r["category"],{"label":r["category"]})["label"],
                      "made":r.get("account_made",""),"archived":r.get("first_archived",""),
                      "person":group_of.get(r["platform"],{}).get("n",0),
                      "alone":r["platform"] in alone,"says":said(r),
                      "evidence":list(r.get("evidence") or [])})
        node_id_by_platform[r["platform"]]=nid
        links.append({"source":cat_ids.get(r["category"],0),"target":nid,"type":"platform"})
        nid+=1

    for r in email_found:
        if r["platform"] in node_id_by_platform:
            if email_root_id:
                links.append({"source":email_root_id,"target":node_id_by_platform[r["platform"]],"type":"email_also"})
        else:
            nodes.append({"id":nid,"label":r["platform"],"type":"platform",
                          "category":r["category"],"color":r["color"],"url":r["url"],
                          "size":12,"confidence":"high","source":"email","og_title":"","phash":False,
                          "person":group_of.get(r["platform"],{}).get("n",0),"says":said(r)})
            node_id_by_platform[r["platform"]]=nid
            links.append({"source":cat_ids.get(r["category"],email_root_id or 0),"target":nid,"type":"platform"})
            nid+=1

    # Pivot nodes
    pivot_root_ids={}
    for alias, pd in (pivot_data or {}).items():
        p_root_id=nid
        nodes.append({"id":nid,"label":f"@{alias}","type":"pivot_root","category":"pivot",
                      "color":"#f59e0b","url":"","size":20,
                      "depth":pd["depth"],"discovered_via":pd["discovered_via"]})
        links.append({"source":0,"target":nid,"type":"pivot"})
        pivot_root_ids[alias]=nid; nid+=1
        for r in pd.get("found",[]):
            nodes.append({"id":nid,"label":r["platform"],"type":"platform",
                          "category":r["category"],"color":r["color"],"url":r["url"],
                          "size":10,"confidence":grade(r),
                          "source":"pivot","og_title":"","phash":False})
            links.append({"source":p_root_id,"target":nid,"type":"pivot_platform"})
            nid+=1

    cross_links = _build_cross_links(found, node_id_by_platform, username)
    for c in cross_links:
        c["why"] = [f"one links to the other ({c.get('via','')})"]
    links.extend(cross_links)

    # pHash match links
    for m in (phash_matches or []):
        s=node_id_by_platform.get(m["platform_a"])
        t=node_id_by_platform.get(m["platform_b"])
        if s and t:
            links.append({"source":s,"target":t,"type":"phash_match",
                          "confidence":m["confidence"],"distance":m["distance"],
                          "why":[f"same picture (hash distance {m['distance']})"]})

    # What agrees and disagrees between accounts (helix_osint.agreement): a
    # line of its own, or the reasons added to a line already drawn.
    drawn = {}
    for l in links:
        if l["type"] in ("cross_link", "phash_match"):
            drawn[tuple(sorted((l["source"], l["target"])))] = l
    for p in ((agreement or {}).get("pairs") or []):
        a, b = node_id_by_platform.get(p["a"]), node_id_by_platform.get(p["b"])
        if a is None or b is None or p.get("verdict") == "one weak difference":
            continue
        why = [f"agree: {x}" for x in p.get("agrees", [])] + [f"differ: {x}" for x in p.get("disagrees", [])]
        key = tuple(sorted((a, b)))
        if key in drawn:
            drawn[key]["why"] = list(dict.fromkeys(drawn[key].get("why", []) + why))
            drawn[key]["verdict"] = p["verdict"]
            continue
        kind = "differ" if p["verdict"] in ("probably different people", "mixed: check by hand") else "agree"
        drawn[key] = {"source": a, "target": b, "type": kind, "why": why, "verdict": p["verdict"]}
        links.append(drawn[key])

    # Why accounts are in one group (helix_osint.people)
    for g in groups:
        for t in g["ties"]:
            a, b = node_id_by_platform.get(t["a"]), node_id_by_platform.get(t["b"])
            if a is None or b is None:
                continue
            why = t["agrees"] + [f"differ: {x}" for x in t["differs"]]
            key = tuple(sorted((a, b)))
            if key in drawn:
                have = " ".join(drawn[key].get("why", []))
                drawn[key]["why"] = drawn[key].get("why", []) + [w for w in why if w not in have]
            else:
                drawn[key] = {"source": a, "target": b, "type": "tie", "why": why, "verdict": g["sure"]}
                links.append(drawn[key])

    # Relationship nodes: declared edges only (helix_osint/relationships.py)
    rel_colors={"employer":"#fbbf24","former_employer":"#a3a3a3","education":"#60a5fa",
                "organization":"#34d399",
                "family":"#f472b6","mentioned":"#94a3b8"}
    rel_names={"employer":"works at","former_employer":"formerly at",
               "education":"studies at","organization":"member of","family":"family",
               "mentioned":"mentions"}
    for e in (relationships or []):
        via="; ".join(f"{x['platform']}: \u201c{x['quote']}\u201d" for x in e["sources"])
        nodes.append({"id":nid,"label":e["target"],"type":"relation","category":"relation",
                      "color":rel_colors.get(e["relation"],"#94a3b8"),
                      "url":e["sources"][0]["url"] if e["sources"] else "","size":11,
                      "confidence":e["confidence"],
                      "source":f"{rel_names.get(e['relation'],e['relation'])} | declared",
                      "og_title":via[:220],"phash":False})
        links.append({"source":0,"target":nid,"type":"relation",
                      "why":[f"{rel_names.get(e['relation'],e['relation'])}, declared: {via[:200]}"]})
        nid+=1

    # Breach exposure: hung off the identifier that leaked
    for v in (breach_verdicts or []):
        if not v.get("breaches"): continue
        if email_root_id is not None and email and v["identifier"]==email.lower():
            anchor_id=email_root_id
        else:
            anchor_id=nid
            nodes.append({"id":nid,"label":v["identifier"],"type":"identifier","category":"breach",
                          "color":"#fbbf24","url":"","size":14})
            links.append({"source":0,"target":nid,"type":"identifier"})
            nid+=1
        shown=v["breaches"][:GRAPH_BREACH_NODES]          # newest first
        rest=v["breaches"][GRAPH_BREACH_NODES:]
        if rest:
            names=", ".join(b["name"] for b in rest)
            nodes.append({"id":nid,"label":f"\u26a0 +{len(rest)} older breaches","type":"breach",
                          "category":"breach","color":"#f87171","url":"","size":12,
                          "source":"full list in the report / JSON / CSV / TXT",
                          "og_title":names[:400]+("\u2026" if len(names)>400 else ""),"phash":False})
            links.append({"source":anchor_id,"target":nid,"type":"breach"})
            nid+=1
        for b in shown:
            nodes.append({"id":nid,"label":f"\u26a0 {b['name']}","type":"breach","category":"breach",
                          "color":"#f87171","url":"","size":9,
                          "source":f"breach {b['date']} | via {', '.join(b['sources'])}",
                          "og_title":"exposed: "+", ".join(b["data_classes"]),"phash":False})
            links.append({"source":anchor_id,"target":nid,"type":"breach"})
            nid+=1

    # Dark-web leads (Ahmia)
    for blk in ((darkweb or {}).get("ahmia") or []):
        for h in blk.get("hits") or []:
            nodes.append({"id":nid,"label":h["onion"][:16]+"\u2026.onion","type":"onion",
                          "category":"darkweb","color":"#a78bfa","url":h["url"],"size":8,
                          "source":f"Ahmia lead | mentions '{h['term']}'",
                          "og_title":h["title"][:160],"phash":False})
            links.append({"source":0,"target":nid,"type":"onion"})
            nid+=1

    ghost_nodes=[{"platform":r["platform"],"url":r["url"],"category":r["category"]}
                 for r in not_found]

    ts=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total=len(results); found_cnt=len(found)
    # Sites the daily check switched off were not asked: say so next to the
    # count, or 54 "checked" of a 56-site list reads like a mistake.
    checked_label = f"Checked ({int(left_out)} left out)" if left_out else "Checked"
    xlink_cnt=len(cross_links); pivot_cnt=len(pivot_data or {})
    phash_cnt=len(phash_matches or [])

    high_conf  = sum(1 for r in found if grade(r)=="high")
    med_conf   = sum(1 for r in found if grade(r)=="medium")
    low_conf   = sum(1 for r in found if grade(r)=="low")

    cat_breakdown = {}
    for r in found:
        cat=r.get("category","other")
        cat_breakdown[cat]=cat_breakdown.get(cat,0)+1
    src_breakdown = {}
    for r in found:
        src=r.get("source","builtin")
        src_breakdown[src]=src_breakdown.get(src,0)+1

    cat_bars=""
    for cat, cnt in sorted(cat_breakdown.items(), key=lambda x:-x[1]):
        meta=CATEGORY_META.get(cat,{"label":cat,"node_color":"#94a3b8"})
        pct=int((cnt/max(found_cnt,1))*100)
        cat_bars+=f'<div class="bar-row"><span class="bar-label">{_html.escape(str(meta["label"]))}</span><div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{_html.escape(str(meta["node_color"]))}"></div></div><span class="bar-count">{cnt}</span></div>\n'

    src_rows=""
    for src, cnt in sorted(src_breakdown.items(), key=lambda x:-x[1]):
        src_rows+=f'<div class="src-row"><span class="src-badge">{_html.escape(str(src))}</span><span class="src-cnt">{cnt}</span></div>\n'

    # Validated by the CLI, but generate_graph is also a library call: escape.
    u_html = _html.escape(username or "")
    e_html = _html.escape(email or "")
    u_file = re.sub(r"[^A-Za-z0-9._-]", "_", username or "graph")

    pills = [f"{found_cnt} found"]
    if xlink_cnt: pills.append(f"cross-links {xlink_cnt}")
    if phash_cnt: pills.append(f"same picture {phash_cnt}")
    if pivot_cnt: pills.append(f"pivots {pivot_cnt}")
    target = f"@{u_html}" + (f" and {e_html}" if email else "") + f": {', '.join(pills)}"

    people_html = "".join(
        f'<button class="who" data-person="{n}"><b>{_html.escape(_people.headline(g))}</b>'
        f'<span>{_html.escape(_people.verdict(g))}, {len(g["accounts"])} account{"s" if len(g["accounts"]) != 1 else ""}</span></button>'
        for n, g in enumerate(groups, 1))
    if who and found:
        people_html = (people_html or '<div class="d-row">Nothing ties any of these accounts to each other.</div>') + (
            f'<div class="d-row">{len(who.get("unknown", []))} with nothing else to go on</div>')
        people_html = f'''    <div class="sp-section">
      <div class="sp-title">Who they probably belong to</div>
      {people_html}
    </div>
'''
    side = people_html + f"""    <div class="sp-section">
      <div class="sp-title">Scan summary</div>
      <div class="stat-grid">
        <div class="stat-box green"><div class="sv">{found_cnt}</div><div class="sl">Found</div></div>
        <div class="stat-box"><div class="sv">{total}</div><div class="sl">{checked_label}</div></div>
        <div class="stat-box amber"><div class="sv">{xlink_cnt}</div><div class="sl">Cross-links</div></div>
        <div class="stat-box grey"><div class="sv">{unanswered_cnt}</div><div class="sl">No clear answer</div></div>
      </div>
    </div>
    <div class="sp-section">
      <div class="sp-title">Same person?</div>
      <div class="conf-row"><div class="conf-row-inner"><div class="conf-dot" style="background:var(--accent)"></div>High</div><span style="color:var(--accent)">{high_conf}</span></div>
      <div class="conf-row"><div class="conf-row-inner"><div class="conf-dot" style="background:var(--blue)"></div>Medium</div><span style="color:var(--blue)">{med_conf}</span></div>
      <div class="conf-row"><div class="conf-row-inner"><div class="conf-dot" style="background:var(--dim)"></div>Low</div><span style="color:var(--dim)">{low_conf}</span></div>
    </div>
    <div class="sp-section">
      <div class="sp-title">By kind</div>
      {cat_bars}
    </div>
    <div class="sp-section">
      <div class="sp-title">By source</div>
      {src_rows}
    </div>
    <div class="sp-section">
      <div class="sp-title">Scan</div>
      <div class="d-row">Target: @{u_html}</div>
      {'<div class="d-row">Email: ' + e_html + '</div>' if email else ''}
      <div class="d-row">Made: {ts}</div>
    </div>"""

    legend = []
    if relationships:
        legend.append('<div class="leg-row"><span class="leg-line" style="border-color:var(--amber)"></span>Declared relationship</div>')
    if any(v.get("breaches") for v in (breach_verdicts or [])):
        legend.append('<div class="leg-row"><span class="leg-dot" style="background:var(--red)"></span>Breach exposure (lead)</div>')
    if any(b.get("hits") for b in ((darkweb or {}).get("ahmia") or [])):
        legend.append('<div class="leg-row"><span class="leg-dot" style="background:var(--violet)"></span>Dark-web lead</div>')

    page = _fill(TEMPLATE.read_text(encoding="utf-8"), {
        "TITLE": u_html, "TARGET": target, "SIDEPANEL": side, "LEGEND": "\n".join(legend),
        "D3": _d3(), "NODES": _script_json(nodes), "LINKS": _script_json(links),
        "GHOSTS": _script_json(ghost_nodes), "FILE": u_file,
        "PEOPLE": _script_json([{"n": n, "label": _people.headline(g), "sure": _people.verdict(g)}
                                for n, g in enumerate(groups, 1)]),
    })
    with open(output_path,"w",encoding="utf-8") as f:
        f.write(page)
    return output_path
