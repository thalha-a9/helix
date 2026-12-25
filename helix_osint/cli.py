#!/usr/bin/env python3
"""
Helix: OSINT Identity Mapper
Author : Thalha Ahmed (@thalha-a9)
Repo   : github.com/thalha-a9/helix

Verification stack (runs in order on every scan):
  1. Local heuristic verifier : always on, zero dependencies
  2. AI verifier (--ai)       : optional, multi-provider (claude/openrouter/nvidia)
"""

import asyncio, argparse, logging, os, sys, time, webbrowser

def _check_deps():
    import importlib.util
    if importlib.util.find_spec("aiohttp") is None:
        print("\n[!] Missing: aiohttp  ->  pip install -r requirements.txt\n"); sys.exit(1)

from helix_osint              import netconfig, __version__
from helix_osint.checker      import (check_username, check_email, validate_username, validate_email,
                                MAX_CONCURRENCY, DEFAULT_CONTROLS)
from helix_osint.location     import annotate_locations, flag_conflicts, describe_subject_location, resolve_countries
from helix_osint.confidence   import score_identity
from helix_osint.relationships import (annotate_relations, build_relationships, edge_line,
                                 unconfirmed_declarations)
from helix_osint.subject      import approved_identifiers, names_on_profiles
from helix_osint.platform_schema import profile_key      # noqa: F401  (part of helix's API)
from helix_osint.graph        import generate_graph
from helix_osint.report       import save_json, save_csv, save_txt
from helix_osint.platforms    import PLATFORMS, CATEGORY_META
_SHIPPED_PLATFORMS = PLATFORMS
from helix_osint.permutations import generate_permutations
from helix_osint.verifier     import run_local_verifier
from helix_osint.phash        import HAS_PHASH, hash_all_avatars, find_matches
from helix_osint.pdf_report   import generate_pdf_report, HAS_WEASYPRINT
from helix_osint.email_permutations import generate_email_permutations
from helix_osint                import evidence, capture, sources
from helix_osint.live           import LiveView, choose_mode, summary_lines
from helix_osint                import agreement, email_intel, people, profile, screen, timeline

G="\033[92m"; Y="\033[93m"; C="\033[96m"; M="\033[95m"; R="\033[91m"
DIM="\033[2m"; B="\033[1m"; RST="\033[0m"

BANNER = f"""{C}{B}
  ██╗  ██╗███████╗██╗     ██╗██╗  ██╗
  ██║  ██║██╔════╝██║     ██║╚██╗██╔╝
  ███████║█████╗  ██║     ██║ ╚███╔╝
  ██╔══██║██╔══╝  ██║     ██║ ██╔██╗
  ██║  ██║███████╗███████╗██║██╔╝ ██╗
  ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝╚═╝  ╚═╝{RST}
  {DIM}Decode the digital DNA of any identity{RST}
  {DIM}v{__version__} | @thalha-a9 | github.com/thalha-a9/helix{RST}
"""

def banner():
    print(BANNER)
    feats = []
    feats.append(f"{G}pHash{RST}"       if HAS_PHASH    else f"{DIM}pHash[pip install imagehash Pillow]{RST}")
    feats.append(f"{G}local verifier{RST}")
    print(f"  {DIM}Engine:{RST} {' | '.join(feats)}\n")


class Progress:
    def __init__(self, total):
        self.total=total; self.start=time.time()
    def update(self, done, total):
        pct  = int((done/total)*38)
        bar  = f"{G}{'#'*pct}{DIM}{'.'*(38-pct)}{RST}"
        el   = time.time()-self.start
        rate = done/el if el>0 else 0
        eta  = int((total-done)/rate) if rate>0 else 0
        print(f"\r  {bar} {C}{done}/{total}{RST} "
              f"{DIM}{rate:.1f}/s eta:{eta}s   {RST}", end="", flush=True)
    def finish(self): print()


def _live_verdict(r: dict, username: str) -> str:
    """Why the local verifier would drop this hit, or "" when it keeps it:
    the same rule run_local_verifier applies after the scan, so the live view
    never shows an account the results will not have."""
    from helix_osint.verifier import _score_result
    is_fp, reason, _ = _score_result(_sanitize([r])[0], username)
    return f"heuristic: {reason}" if is_fp else ""


def _tally(results: list) -> dict:
    """{kind: count} of the sites that gave no clear answer, by checker.unanswered_kind."""
    from helix_osint.checker import unanswered_kind
    out = {}
    for r in results:
        kind = unanswered_kind(r)
        if kind:
            out[kind] = out.get(kind, 0) + 1
    return out


def _sanitize(results: list) -> list:
    defaults = {
        "platform":"","url":"","category":"other","color":"#94a3b8",
        "found":False,"error":None,"confidence":"low","bio_links":{},
        "target_type":"username","source":"builtin","status_code":None,
        "og_title":"","avatar_url":"","phash":"","final_url":"",
        "location_hints":[],"location_countries":[],
        "location_conflict":False,"location_note":"",
        "identity_confidence":"","selectors":[],"evidence":[],
        "declared_bio":"", "detection_method":"",
    }
    safe = []
    for r in results:
        entry = {**defaults, **r}
        entry.pop("_page_text", None)  # internal only: never written to reports
        entry.pop("_profile_raw", None)
        entry.pop("_capture", None)    # raw bytes: saved by helix_osint.capture, never inlined
        entry.pop("_retry_after", None)
        for k in ("platform","url","category","error","og_title","final_url"):
            if entry[k] is not None:
                entry[k] = str(entry[k]).encode("utf-8","replace").decode("utf-8")
        safe.append(entry)
    return safe


def _merge_source(platform_map: dict, label: str, loaded: dict) -> None:
    """Add a database's platforms (see helix_osint.sources.merge) and say how many."""
    _say_merged(label, sources.merge(platform_map, loaded), len(platform_map))


def _say_merged(label: str, counts: dict, total: int) -> None:
    skipped = sources.merge_note(counts)
    note = f"  {DIM}({skipped} skipped){RST}" if skipped else ""
    print(f"  {G}[+]{RST} {label}: +{counts['added']} -> total {total}{note}\n")


def unanswered_line(results) -> str:
    """How many sites gave no clear answer, and why: a site that was not
    reached is not a site without an account."""
    s = evidence.summarise(results)
    if not s["unanswered"]:
        return ""
    why = ", ".join(f"{k} {reason}" for reason, k in list(s["unanswered_by_reason"].items())[:3])
    if not s["answered"]:
        return (f"No site gave a clear answer ({why}), so nothing was checked: look at the "
                f"connection, or that Tor or the proxy is running.")
    return (f"{s['unanswered']} of {s['attempted']} sites gave no clear answer ({why}); "
            f"an account there would not be found.")


def _print_found(found, note="", results=None):
    if not found:
        answered = evidence.summarise(results)["answered"] if results is not None else None
        if answered == 0:
            print(f"  {Y}Nothing was checked: no site answered.{RST}")
        else:
            print(f"  {DIM}None found{f' among the {answered} sites that answered' if answered else ''}.{RST}")
        return
    if note: print(f"  {DIM}{note}{RST}")
    cur_cat = None
    for r in sorted(found, key=lambda x: x["category"]):
        if r["category"] != cur_cat:
            cur_cat = r["category"]
            lbl = CATEGORY_META.get(cur_cat,{}).get("label",cur_cat).upper()
            print(f"  {DIM}-- {lbl} {'-'*(44-len(lbl))}{RST}")
        cf  = f" {G}*{RST}" if r.get("confidence")=="high" else ""
        xl  = f" {C}<->{RST}" if r.get("bio_links")          else ""
        ph  = f" {M}~{RST}" if r.get("phash")              else ""
        src = {"sherlock":f" {DIM}[S]{RST}","wmn":f" {DIM}[W]{RST}",
               "maigret":f" {DIM}[M]{RST}","maigret_engine":f" {DIM}[M]{RST}",
               "fediverse":f" {DIM}[F]{RST}", "holehe":f" {M}[H]{RST}"}.get(r.get("source",""),"")
        lc  = f" {R}! location conflict{RST}" if r.get("location_conflict") else ""
        print(f"  {G}[+]{RST} {r['platform']:<24}{DIM}{r['url']}{RST}{cf}{xl}{ph}{src}{lc}")


def _fd_soft_limit() -> int:
    """Open-file allowance of this process (every in-flight probe holds a socket)."""
    try:
        import resource
        return resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except Exception:
        return 1024


def concurrency_warning(requested: int, fd_limit: int = None) -> str:
    """A warning when --concurrency would run the process out of sockets, else ''."""
    if not requested:
        return ""
    fd_limit = _fd_soft_limit() if fd_limit is None else fd_limit
    if requested > MAX_CONCURRENCY:
        return f"--concurrency capped at {MAX_CONCURRENCY}"
    # Each probe needs a socket plus headroom for DNS threads, files and stdio.
    if requested * 2 > fd_limit:
        return (f"--concurrency {requested} needs ~{requested * 2} open files but this shell "
                f"allows {fd_limit}: raise it (ulimit -n {requested * 4}) or expect "
                f"connection errors")
    return ""


def output_within_cwd(path: str, cwd: str = None) -> bool:
    """True when `path` is the working directory or inside it. A string-prefix
    test is not enough: /work/helix-evil starts with /work/helix."""
    base = os.path.realpath(cwd or os.getcwd())
    target = os.path.realpath(path)
    try:
        return os.path.commonpath([base, target]) == base
    except ValueError:          # different drives on Windows
        return False


def scan_health_warning(results: list, threshold: float = 0.5) -> str:
    """A warning when most sites could not be reached at all, else ''."""
    if not results:
        return ""
    dead = sum(1 for r in results
               if str(r.get("error") or "") == "timeout"
               or str(r.get("error") or "").startswith(("connection_error", "Cannot connect")))
    if dead / len(results) < threshold:
        return ""
    return (f"{dead} of {len(results)} sites could not be reached, so these results do not "
            f"show where the username exists")


def _short(text: str, limit: int = 70) -> str:
    """Trim to `limit` characters on a word boundary, with an ellipsis."""
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(" ,:;([") + "..."


def _effective_concurrency(n: int, requested) -> int:
    from helix_osint.checker import _dynamic_concurrency
    return _dynamic_concurrency(n, requested)


def _print_record(record: dict):
    """The end-of-run block a screen recording of a record attempt must show."""
    s, a = record["summary"], record["attempt"]
    is_email = a.get("target_type") == "email"
    line = "=" * 66
    print(f"  {C}{B}{line}{RST}")
    print(f"  {C}{B}  RECORD ATTEMPT | Helix {record['tool']['version']} | "
          f"{a['username'] if is_email else '@' + a['username']}{RST}")
    print(f"  {C}{B}{line}{RST}")
    print(f"  Purpose   {a.get('purpose', evidence.PURPOSE_NOT_STATED)}"
          + (f"   Collector {a['collector']}" if a.get("collector") else ""))
    print(f"  Started   {a['started_utc']}   Finished {a['finished_utc']}")
    print(f"  Duration  {a['wall_seconds']} s")
    print(f"  Sites     {s['attempted']} attempted | {G}{s['answered']} answered{RST} | "
          f"{Y}{s['unanswered']} no clear answer{RST}")
    if is_email:
        print(f"  Found     {G}{B}{s['found']}{RST} site{'' if s['found'] == 1 else 's'} with an account "
              f"for this address")
    else:
        n = a.get("controls")
        print(f"  Found     {G}{B}{s['found']}{RST} account{'' if s['found'] == 1 else 's'}, each verified live against "
              f"{n or 'two'} made-up usernames")
    for why, k in list(s["unanswered_by_reason"].items())[:6]:
        print(f"  {DIM}            {k:>5}  {why}{RST}")
    print(f"  Database  {record['database']['sites']} sites | sha256 {record['database']['sha256'][:16]}...")
    off = record["database"].get("switched_off")
    if off:
        print(f"  {DIM}            {off['count']:>5}  more sites left out: switched off by the "
              f"daily site check{RST}")
    print(f"  Evidence  {record['_paths']['evidence']}")
    print(f"  {B}FINGERPRINT  {record['fingerprint']}{RST}")
    print(f"  {DIM}Check it:  {_prog_name()} --verify-evidence {record['_paths']['evidence']} "
          f"{record['_paths']['sites']}{RST}")
    print(f"  {C}{B}{line}{RST}\n")




def _quiet_network_noise(loop, context):
    """Swallow per-site network failures that asyncio would otherwise print."""
    exc = context.get("exception")
    if isinstance(exc, (OSError, asyncio.TimeoutError, asyncio.CancelledError)):
        return
    loop.default_exception_handler(context)


async def run(args):
    """One scan. With --full (and for callers that never heard of it) every
    step is printed as it happens; else the answer comes on one screen."""
    if getattr(args, "full", True):
        return await _scan(args)
    return await one_screen(args)


async def _scan(args, stage=None):
    """`stage` is the one-screen view (OneScreen) when that is what the user
    sees: it gets the live view, the result, and the parts of the output the
    user asked for by name (front)."""
    front = stage.front if stage else (lambda on: None)
    _dossier_since = time.time()
    # With thousands of concurrent probes, one site's DNS or socket failure can
    # surface as an unretrieved-exception traceback; it is already recorded
    # as that site's error, so keep it off the terminal.
    asyncio.get_running_loop().set_exception_handler(_quiet_network_noise)
    if stage is None:
        banner()

    if args.providers:
        from helix_osint.adapters.ai_verifier import provider_status
        print(f"\n  {C}AI Providers:{RST}\n{provider_status()}\n"); return

    username = args.username.strip().lstrip("@") if args.username else None
    email    = args.email.strip()               if args.email    else None

    phone_info = None
    if getattr(args, "phone", None):
        from helix_osint import phone as phonelib
        if not (getattr(args, "purpose", None) or "").strip():
            print(f"{R}[!] --phone needs --purpose: say why this number is looked up{RST}\n"); sys.exit(1)
        try:
            phone_info = phonelib.report(args.phone, show=getattr(args, "show_number", False))
        except ValueError as e:
            print(f"{R}[!] --phone: {e}{RST}\n"); sys.exit(1)

    if not username and not email and not phone_info:
        print(f"{R}[!] Provide -u username and/or -e email{RST}\n"); sys.exit(1)
    if username:
        ok, msg = validate_username(username)
        if not ok: print(f"{R}[!] {msg}{RST}\n"); sys.exit(1)
    if email:
        ok, msg = validate_email(email)
        if not ok: print(f"{R}[!] {msg}{RST}\n"); sys.exit(1)
    if getattr(args, "as_browser", False):
        from helix_osint.checker import BROWSER_MISSING, HAS_CURL_CFFI
        if not HAS_CURL_CFFI:
            print(f"{R}[!] --as-browser: {BROWSER_MISSING}{RST}\n"); sys.exit(2)
        print(f"  {Y}[!]{RST} {DIM}Browser mode: sites that read the TLS fingerprint are asked as "
              f"Chrome. Every other site sees Helix's own name. The record says so.{RST}")

    # People who asked to be left out are not looked up, whatever the options.
    from helix_osint import leftout
    downloads = args.wmn or args.sherlock or args.maigret or getattr(args, "fediverse", False)
    if downloads:
        await leftout.refresh()                      # with the databases, once a day
    left_out_tokens = leftout.load()
    for ident in (username, email, phone_info and phone_info["_e164"]):
        if ident and leftout.is_left_out(ident, left_out_tokens):
            if phone_info and ident == phone_info["_e164"]:
                ident = phone_info["number"]
            print(f"  {Y}[!]{RST} {ident} {leftout.REFUSAL}")
            print(f"  {DIM}    How the list works: docs/LEFT_OUT.md{RST}\n")
            sys.exit(3)

    nsfw = getattr(args, "nsfw", False)
    platform_map = await sources.load(
        wmn=args.wmn, sherlock=args.sherlock, maigret=args.maigret,
        fediverse=getattr(args, "fediverse", False), nsfw=nsfw,
        builtin=None if PLATFORMS is _SHIPPED_PLATFORMS else PLATFORMS,
        own_file=getattr(args, "sites_file", None),
        timeouts={"wmn": args.wmn_timeout, "sherlock": args.sherlock_timeout,
                  "maigret": args.maigret_timeout},
        on_start=lambda text: print(f"  {C}[*]{RST} {text}"), on_merged=_say_merged)

    # Sites the daily check found dead or broken are left out, and said so.
    left_out, off_list = [], {}
    if not getattr(args, "include_off", False):
        from helix_osint import health
        if downloads:
            await health.refresh_switched_off()     # with the databases, once a day
        off_list = health.load_switched_off()
        platform_map, left_out = health.apply_switched_off(platform_map, off_list)
        if left_out:
            print(f"  {DIM}[i] {len(left_out)} site(s) left out: dead or broken on "
                  f"{health.OFF_AFTER} daily checks in a row (list of "
                  f"{str(off_list.get('updated_utc', ''))[:10] or 'unknown date'}). "
                  f"--include-off scans them anyway.{RST}\n")

    platform_map = sources.well_known(platform_map) if getattr(args, "quick", False) \
        else sources.best_first(platform_map)

    # Strip leading dots/underscores so output dir isn't hidden on Linux
    # e.g. .rxzikhx. -> rxzikhx_
    _raw_label = username or (email.replace("@","_at_").replace(".","_") if email else "phone")
    label = _raw_label.lstrip("._") or _raw_label.replace(".","_").replace("-","_") or "scan"
    _raw_out = args.output or os.path.join("results", label)
    out = os.path.realpath(_raw_out)
    if args.output and not output_within_cwd(out):
        print(f"{R}[!] --output path must be within current directory{RST}"); sys.exit(1)
    os.makedirs(out, exist_ok=True)

    targets = []
    if username: targets.append(f"{C}@{username}{RST}")
    if email:    targets.append(f"{M}{email}{RST}")
    if phone_info: targets.append(f"{M}{phone_info['number']}{RST}")
    print(f"  {DIM}Target   :{RST} {' + '.join(targets)}")
    print(f"  {DIM}Platforms:{RST} {len(platform_map)}")
    concurrency = getattr(args, "concurrency", None)
    if concurrency:
        print(f"  {DIM}Parallel :{RST} {min(concurrency, MAX_CONCURRENCY)} probes in flight")
        warn = concurrency_warning(concurrency)
        if warn:
            print(f"  {Y}[!]{RST} {warn}")
    ver_str = f"{G}Local heuristics{RST}"
    if args.ai: ver_str += f" + {C}AI ({args.ai}){RST}"
    print(f"  {DIM}Verifier :{RST} {ver_str}")
    if args.location:
        print(f"  {DIM}Location :{RST} {C}{describe_subject_location(args.location)}{RST}")
    egress = netconfig.describe()
    if netconfig.get_proxy():
        why = await netconfig.proxy_reachable()
        if why:
            hint = (" (is Tor running? sudo systemctl start tor)"
                    if netconfig.get_proxy() == netconfig.TOR_PROXY else "")
            print(f"  {R}[!] Proxy {netconfig.redact(netconfig.get_proxy())} is unreachable: "
                  f"{why}{hint}{RST}")
            print(f"  {DIM}      Not scanning: every probe would fail and read as "
                  f"'no accounts found'.{RST}\n")
            sys.exit(2)
    if netconfig.get_proxy():
        print(f"  {DIM}Network  :{RST} {G}{egress}{RST}\n")
    elif egress.startswith("env "):
        # HTTP(S)_PROXY from the environment: traffic does not leave from this
        # IP, but the analyst did not choose the route on the command line.
        print(f"  {DIM}Network  :{RST} {G}{egress}{RST}")
        print(f"  {DIM}           proxy taken from the environment; pass --proxy or --tor "
              f"to choose the route explicitly{RST}\n")
    else:
        print(f"  {DIM}Network  :{RST} {Y}{egress}{RST}")
        print(f"  {DIM}           every probed platform logs your IP; "
              f"use --tor or --proxy for real investigations{RST}\n")

    # Public directories for the address, and the username they point to when
    # only an address was given.
    directory_rows, address_facts, guessed_from = [], {}, ""
    if email and getattr(args, "directories", False):
        asked = ", ".join(d[0] for d in email_intel.DIRECTORIES)
        if not getattr(args, "include_off", False):
            from helix_osint import health
            await health.refresh_switched_off()       # which of them passed today's check
        print(f"  {C}[*]{RST} Asking {len(email_intel.DIRECTORIES)} public directories about the address...")
        print(f"  {DIM}    {asked}. They see the address or a code of it; its owner sees nothing. "
              f"--no-directories skips them.{RST}")
        directory_rows, address_facts = await asyncio.gather(
            email_intel.directories(email), email_intel.address_facts(email))
        print(f"  {DIM}    The address: {email_intel.facts_line(address_facts)}{RST}")
        for row in directory_rows:
            who = "" if row["written_by"] == email_intel.OWNER else f" {DIM}(anyone can write this){RST}"
            for f in row["found"]:
                says = email_intel.said(f["says"])
                print(f"  {G}[+]{RST} {f['platform']}: {says or 'has an entry'}{who}  {DIM}{f['url']}{RST}")
            if row["status"].startswith("not checked"):
                print(f"  {DIM}    {row['directory']}: {row['status']}{RST}")
        print()
        if not username and getattr(args, "follow_email", False) and not getattr(args, "record_attempt", False):
            username, guessed_from = username_for(directory_rows, address_facts, email, left_out_tokens)
            if username:
                platform_map = sources.well_known(platform_map)
                print(f"  {DIM}{guessed_from}{RST}\n")

    record=None;  email_record=None
    results=[];  email_results=[];  email_guesses={};  pivot_data={};  phash_matches=[]; loc_conflicts=[]
    identity_tree=None
    live_view=None; _scan_start=time.time()
    avatar_hashes={}; profile_names={}; timeline_data={}; agreement_data={}
    real_name="";  real_name_source="";  identity_counts={}
    wayback_data={}; crt_data={}; paste_data={}; github_intel={}

    # Username scan
    if username:
        if args.permutations and not getattr(args, "json_out", False):   # --json never asks
            perms = [p for p in generate_permutations(username)
                     if not leftout.is_left_out(p, left_out_tokens)]
            print(f"  {C}[*]{RST} {len(perms)} permutations available")
            try:   choice = input(f"  {DIM}Scan all? [y/N]: {RST}").strip().lower()
            except EOFError:
                choice = "n"
                print()            # no one to answer: end the prompt line
            if choice == "y":
                pall = {}
                for p in perms:
                    pg = Progress(len(platform_map))
                    pr = await check_username(p,platforms=platform_map,progress_cb=pg.update,
                                              concurrency=concurrency)
                    pg.finish()
                    pr = _sanitize(pr)
                    pr, _ = run_local_verifier(pr, p)
                    fp = [r for r in pr if r.get("found")]
                    if fp: pall[p]=fp; print(f"  {G}[+]{RST} {C}{p}{RST}: {len(fp)} profiles")
                if pall:
                    import json
                    pp = os.path.join(out, f"{label}_permutations.json")
                    with open(pp,"w",encoding="utf-8") as f:
                        json.dump({k:[r["url"] for r in v] for k,v in pall.items()},f,indent=2)
                    print(f"  {G}[+]{RST} Perms -> {pp}\n")

        _scan_start = time.time()
        _started_utc = evidence.utc_now()
        n_controls = max(DEFAULT_CONTROLS, getattr(args, "controls", None) or 0)
        if stage:
            live_view = stage.start(username, len(platform_map), n_controls)
        else:
            live_view = LiveView(sys.stdout, mode=choose_mode(sys.stdout, getattr(args, "plain", False),
                                                              getattr(args, "quiet", False)),
                                 verify=lambda r: _live_verdict(r, username), controls=n_controls)
        print(f"  {DIM}Scanning @{username} across {len(platform_map)} platforms...{RST}\n")
        raw_results = await check_username(username,platforms=platform_map,
                                           event_cb=live_view.event,
                                           control=not args.no_control,
                                           concurrency=concurrency,
                                           retry_timeouts=True if getattr(args, "record_attempt", False) else None,
                                           controls=n_controls,
                                           capture=getattr(args, "save_pages", False),
                                           recover=not getattr(args, "no_recover", False),
                                           as_browser=getattr(args, "as_browser", False))
        live_view.close()
        # Runs before _sanitize strips the raw page text it reads from.
        annotate_locations(raw_results)
        annotate_relations(raw_results)
        if getattr(args, "profiles", True) and any(r.get("_profile_raw") for r in raw_results):
            print(f"  {C}[*]{RST} Reading what each profile says about its owner...")
            said = await profile.complete(raw_results, platform_map, username,
                                          compare=not getattr(args, "no_compare", False))
            print(f"  {DIM}    {said} of the profiles say something of their own{RST}\n")
        if phone_info:
            # Does a found account show the number? Read from the page already
            # received, before that text is dropped. No request is made.
            for r in raw_results:
                if r.get("found") and phonelib.shown_in(r.get("_page_text") or "", phone_info["_number"]):
                    r["shows_phone"] = True
        captures = {r["platform"]: r.pop("_capture") for r in raw_results if "_capture" in r}
        results = _sanitize(raw_results)

        ctrl_dropped = sorted(r["platform"] for r in results if r.get("control_failed"))
        if ctrl_dropped:
            print(f"\n  {Y}[control]{RST} Discarded {len(ctrl_dropped)} platform(s) that also "
                  f"'find' a random nonexistent username:")
            print(f"  {DIM}  {', '.join(ctrl_dropped[:12])}"
                  f"{f' ... +{len(ctrl_dropped)-12} more' if len(ctrl_dropped) > 12 else ''}{RST}")
        unconfirmed = sorted(r["platform"] for r in results if r.get("unconfirmed"))
        if unconfirmed:
            print(f"\n  {Y}[unconfirmed]{RST} {len(unconfirmed)} platform(s) also showed an account for a "
                  f"made-up name of the same length (any short name works there, or that name is "
                  f"taken), so they are not reported:")
            print(f"  {DIM}  {', '.join(unconfirmed[:12])}"
                  f"{f' ... +{len(unconfirmed)-12} more' if len(unconfirmed) > 12 else ''}{RST}")

        # Local heuristic verifier
        results, purge_log = run_local_verifier(results, username)
        if purge_log:
            print(f"\n  {Y}[heuristic]{RST} Purged {len(purge_log)} false positive(s):")
            for p in purge_log[:5]:
                print(f"  {DIM}  {p['platform']}: {p['reason'][:70]}{RST}")
            if len(purge_log) > 5:
                print(f"  {DIM}  ... +{len(purge_log)-5} more{RST}")

        # Saved pages: the exact response for every reported account
        pages = None
        if getattr(args, "save_pages", False):
            pages = capture.save(out, label, username, results, captures)
            if pages:
                print(f"\n  {G}[+]{RST} Saved {len(pages['pages'])} page(s) as received, each "
                      f"hashed -> {pages['_dir']}{os.sep}index.html")
            else:
                print(f"\n  {DIM}  No pages to save: no account was found{RST}")
        captures.clear()

        # Record-attempt evidence (the core scan only, nothing added after)
        if getattr(args, "record_attempt", False):
            record = evidence.write(out, label, dict(
                username=username, results=results, platform_map=platform_map,
                started=_started_utc, finished=evidence.utc_now(),
                wall_seconds=time.time() - _scan_start, argv=sys.argv,
                concurrency=_effective_concurrency(len(platform_map), concurrency),
                control=not args.no_control, pages=pages,
                purpose=getattr(args, "purpose", None) or "",
                collector=getattr(args, "collector", None) or "",
                as_browser=getattr(args, "as_browser", False),
                switched_off=({"count": len(left_out),
                               "list_updated_utc": off_list.get("updated_utc", "")}
                              if left_out else None),
                controls=None if args.no_control
                else max(DEFAULT_CONTROLS, getattr(args, "controls", None) or 0)))

        # Maigret engine (leads only: verified by Helix)
        if args.maigret_engine:
            from helix_osint.adapters.maigret_engine import run_engine
            print(f"\n  {C}[*]{RST} Maigret engine (top {args.maigret_top} sites): "
                  f"{DIM}this can take several minutes; lower --maigret-top to go faster{RST}")
            eng = await run_engine(username, known_platforms=platform_map.keys(),
                                   timeout=args.maigret_timeout, top_sites=args.maigret_top,
                                   control=not args.no_control)
            if eng["error"]:
                print(f"  {Y}[!]{RST} {eng['error']}")
            else:
                annotate_locations(eng["results"])
                annotate_relations(eng["results"])
                eng_results, eng_purged = run_local_verifier(_sanitize(eng["results"]), username)
                results.extend(eng_results)
                kept = sum(1 for r in eng_results if r.get("found"))
                failed = len(eng_results) - kept - len(eng_purged)
                print(f"  {G}[+]{RST} Maigret: {eng['leads']} leads | "
                      f"{eng['skipped_known']} already checked by Helix | "
                      f"{G}{kept} verified{RST} | {Y}{len(eng_purged)} purged{RST} | "
                      f"{DIM}{failed} rejected on re-check (blocked, unverifiable or page doesn't name the user){RST}")
                for p in eng_purged[:5]:
                    print(f"  {DIM}  {p['platform']}: {p['reason'][:70]}{RST}")

        # AI verifier
        if args.ai:
            from helix_osint.adapters.ai_verifier import verify_with_ai, apply_verdict
            print(f"\n  {C}[*]{RST} AI verification ({args.ai})...")
            verdict = await verify_with_ai(results, provider=args.ai)
            if verdict.get("error"):
                print(f"  {Y}[!]{RST} AI error: {verdict['error']}")
            else:
                results = apply_verdict(results, verdict)
                ai_n    = len(verdict.get("purged",[]))
                print(f"  {G}[+]{RST} AI ({verdict.get('model','?')}): {ai_n} additional purged")
                for why in verdict.get("fallback_from", []):
                    print(f"  {DIM}      skipped: {_short(why)}{RST}")

        # Location conflict check
        loc_conflicts = flag_conflicts(results, args.location) if args.location else []
        if loc_conflicts:
            if stage:
                stage.behind.notes.append(f"{len(loc_conflicts)} account(s) state another place than {args.location}: "
                                          f"{', '.join(c['platform'] for c in loc_conflicts[:6])}")
            print(f"\n  {R}{B}{'!'*54}{RST}")
            print(f"  {R}{B}  LOCATION CONFLICT: {len(loc_conflicts)} candidate(s) "
                  f"contradict the known subject location{RST}")
            print(f"  {R}{B}{'!'*54}{RST}")
            for c in loc_conflicts:
                print(f"  {R}[x]{RST} {B}{c['platform']}{RST} {DIM}{c['url']}{RST}")
                print(f"      {Y}states{RST} {', '.join(c['stated'])}  "
                      f"{DIM}|{RST}  {Y}expected{RST} {', '.join(c['expected'])}")
                if c["hints"]:
                    print(f"      {DIM}evidence: {' | '.join(c['hints'][:3])}{RST}")
            print(f"  {DIM}  Verify these before confirming: a conflicting location "
                  f"often means a different person.{RST}\n")

        unreachable = scan_health_warning(results)
        if unreachable:
            print(f"\n  {R}{B}[!] {unreachable}{RST}")
            print(f"  {DIM}      'Not found' below means 'not reached' for those sites: check the "
                  f"network or proxy and scan again.{RST}")

        found_u  = [r for r in results if r.get("found")]
        # Same count as the graph: bio links that point at another found profile
        # of this username (not "profiles that have any bio link").
        from helix_osint.graph import _build_cross_links
        xlinks   = len(_build_cross_links(found_u, {r["platform"]: i for i, r in enumerate(found_u)},
                                          username))

        # Names stated on OG-verified profiles. A name belongs to that profile,
        # not yet to the subject: identity confidence decides that later.
        names = names_on_profiles(found_u, username)
        profile_names = names
        for r in found_u:                      # and full names read from the other pages
            n = (r.get("profile") or {}).get("name", "")
            if len(n.split()) > 1 and r["platform"] not in names.get(n, []):
                names.setdefault(n, []).append(r["platform"])
        if names:
            real_name = next(iter(names))
            real_name_source = names[real_name][0]
            shown = "; ".join(f"{C}{n}{RST} ({', '.join(p)})" for n, p in names.items())
            print(f"  {G}[+]{RST} Name{'s' if len(names) > 1 else ''} on found profiles: {shown}")
            if len(names) > 1:
                print(f"  {DIM}      Different names under one username usually mean different "
                      f"people: check before using any of them.{RST}")
        elapsed  = time.time()-_scan_start

        print(f"\n  {B}{'-'*54}{RST}")
        print(f"  {G}{B}Found {len(found_u)}/{len(results)}{RST}  "
              f"{C}Cross-links {xlinks}{RST}  {DIM}Time {elapsed:.1f}s{RST}")
        gap = unanswered_line(results)
        if gap:
            print(f"  {Y}[!]{RST} {DIM}{gap}{RST}")
        print(f"  {B}{'-'*54}{RST}")
        _print_found(found_u, results=results)
        print(f"\n  {G}*{RST}=OG-verified  {C}<->{RST}=bio  {DIM}[S]{RST}=Sherlock  {DIM}[W]{RST}=WMN  {DIM}[M]{RST}=Maigret  {DIM}[F]{RST}=Fediverse  {M}~{RST}=avatar\n")

        # Email permutation
        if args.email_permute and found_u:
            print(f"  {C}[*]{RST} Generating email permutations...")
            email_perms = generate_email_permutations(username, real_name)
            if email_perms:
                print(f"  {G}[+]{RST} {len(email_perms)} likely email(s) generated:")
                for ep in email_perms[:12]:
                    print(f"  {DIM}  {ep}{RST}")
                if args.holehe:
                    print(f"  {C}[*]{RST} Running holehe on top permutations...")
                    from helix_osint.adapters.holehe_adapter import load_with_fallback as holehe_run
                    for ep in email_perms[:3]:
                        ep_res = _sanitize(await holehe_run(ep, include_nsfw=getattr(args, "nsfw", False)))
                        ep_found = [r for r in ep_res if r.get("found")]
                        if ep_found:
                            # A guessed address may be anyone's: a lead, never
                            # "email confirmed" for identity scoring or the graph.
                            print(f"  {Y}[?]{RST} {C}{ep}{RST} (guessed): has accounts on "
                                  f"{', '.join(r['platform'] for r in ep_found)}")
                            email_guesses[ep] = [r["platform"] for r in ep_found]
                    if email_guesses:
                        print(f"  {DIM}  Guessed addresses can belong to anyone; verify them before "
                              f"treating them as the subject's.{RST}")
            print()

        # pHash
        if args.phash:
            if not HAS_PHASH:
                print(f"  {Y}[!]{RST} pip install imagehash Pillow\n")
            else:
                from helix_osint.phash import pillow_warning
                warn = pillow_warning()
                if warn:
                    print(f"  {Y}[!]{RST} {warn}")
                print(f"  {C}[*]{RST} Hashing avatars...")
                hashes = await hash_all_avatars(found_u)
                avatar_hashes = hashes or {}
                if hashes:
                    phash_matches = find_matches(hashes)
                    for r in results:
                        if r["platform"] in hashes: r["phash"]=hashes[r["platform"]]
                    if phash_matches:
                        print(f"  {G}[+]{RST} {M}Avatar matches:{RST}")
                        for m in phash_matches:
                            icon = "=" if m["match_type"]=="exact" else "~"
                            print(f"  {M}[~]{RST} {icon} {m['platform_a']} <-> {m['platform_b']}  "
                                  f"conf:{m['confidence']}")
                with_avatar = sum(1 for r in found_u if r.get("avatar_url"))
                if not phash_matches:
                    print(f"  {DIM}  Hashed {len(hashes)} of {with_avatar} profile picture(s); "
                          f"no picture appears on two accounts{RST}")
                print()

        # Wayback Machine
        if args.wayback:
            print(f"  {C}[*]{RST} Checking Wayback Machine (Archive.org)...")
            from helix_osint.modules.wayback import LIMIT as WB_LIMIT
            from helix_osint.modules.wayback import check_profiles as wb_check
            if len(found_u) > WB_LIMIT:
                print(f"  {DIM}  Looking up {WB_LIMIT} of {len(found_u)} found profiles "
                      f"(social, developer and forum sites first){RST}")
            wayback_data = await wb_check(found_u, username)
            archived = {p: w for p, w in wayback_data.items() if not w.get("error")}
            failed   = {p: w for p, w in wayback_data.items() if w.get("error")}
            if archived:
                print(f"  {G}[+]{RST} Wayback: {len(archived)} profile(s) archived")
                for plat, wd in archived.items():
                    clues = wd.get("identity_clues", [])
                    print(f"  {DIM}  {plat}: {wd['first_seen']} -> {wd['last_seen']}"
                          f" | archived in {wd['months']} month(s)"
                          + (f" | old bio: {'; '.join(clues[:3])}" if clues else "") + RST)
            if failed:
                why = next(iter(failed.values()))["error"].replace("not checked: ", "")
                print(f"  {Y}[!]{RST} {DIM}Wayback not checked for {len(failed)} profile(s): {_short(why)}{RST}")
            if not archived and not failed:
                print(f"  {DIM}  None of the found profiles are archived{RST}")
            print()

        # GitHub Deep Recon (auto-runs when GitHub found)
        github_r = next((r for r in found_u if r["platform"] == "GitHub"), None)
        if github_r:
            print(f"  {C}[*]{RST} GitHub deep recon for github.com/{username}... "
                  f"{DIM}(facts about that account: it is the subject's only if corroborated below){RST}")
            from helix_osint.modules.github_deep import run as gh_run
            intel = await gh_run(username)
            github_intel = intel
            if intel.get("error"):
                print(f"  {Y}[!]{RST} {intel['error']}")
            else:
                if intel.get("emails"):
                    print(f"  {G}[+]{RST} GitHub emails: {', '.join(intel['emails'])}")
                if intel.get("orgs"):
                    orgs = ', '.join(o['name'] for o in intel['orgs'])
                    print(f"  {G}[+]{RST} Orgs: {orgs}")
                if intel.get("timezone",{}).get("timezone") not in ("","insufficient data",None):
                    tz = intel["timezone"]
                    print(f"  {G}[+]{RST} Timezone: {tz['timezone']} "
                          f"(conf: {tz.get('confidence','?')}, "
                          f"peak: {tz.get('peak_hour','?')})")
                if intel.get("npm_packages"):
                    pkgs = ', '.join(p['name'] for p in intel['npm_packages'])
                    print(f"  {G}[+]{RST} npm packages: {pkgs}")
            print()

        # Certificate Transparency
        if args.crt:
            print(f"  {C}[*]{RST} Certificate transparency (crt.sh)...")
            from helix_osint.modules.crt import run as crt_run
            crt_data = await crt_run(username, email)
            st = crt_data.get("status", {})
            if crt_data["email_domains"]:
                print(f"  {G}[+]{RST} CRT: on certificates listing {email}: "
                      f"{', '.join(crt_data['email_domains'][:8])}")
            if crt_data["named_domains"]:
                nd = crt_data["named_domains"]
                print(f"  {Y}[?]{RST} CRT: {len(nd)} domain(s) named '{username}' (leads only, "
                      f"anyone can register a name):")
                print(f"  {DIM}    {', '.join(nd[:10])}{' ...' if len(nd) > 10 else ''}{RST}")
            for kind, state in st.items():
                if state != "ok":
                    print(f"  {Y}[!]{RST} {DIM}CRT {kind}: {state}{RST}")
            if not crt_data["all_domains"] and all(v == "ok" for v in st.values()):
                print(f"  {DIM}  No matching domains in CT logs{RST}")
            print()

        # Paste Intelligence
        if args.paste:
            print(f"  {C}[*]{RST} Paste intelligence (GitHub Gists)...")
            from helix_osint.modules.paste import run as paste_run
            paste_data = await paste_run(username, email)
            for g in paste_data.get("gists", [])[:3]:
                print(f"  {G}[+]{RST} {DIM}[gist of github.com/{username}] {g['description'][:50]}: {g['url']}{RST}")
            for key, what in (("username_pastes", username), ("email_pastes", email)):
                for p in paste_data.get(key, [])[:3]:
                    print(f"  {Y}[?]{RST} {DIM}[paste mentioning {what}] {p['url']}{RST}")
            for src, state in paste_data.get("status", {}).items():
                if state != "ok":
                    print(f"  {Y}[!]{RST} {DIM}Paste {src}: {state}{RST}")
            if not paste_data.get("total") and paste_data.get("status", {}).get("gists") == "ok":
                print(f"  {DIM}  No public gists found{RST}")
            print()

        # Pivot
        if args.pivot:
            from helix_osint.pivot import pivot_scan
            depth = min(args.pivot_depth, 4)
            print(f"  {C}[*]{RST} Recursive pivot (depth {depth})...")
            def pcb(alias, d, n):
                print(f"  {G}[>]{RST} @{alias} depth={d} -> {n} profiles")
            pivot_data = await pivot_scan(username,results,platform_map,depth,pcb,
                                          concurrency=concurrency)
            if pivot_data:
                for alias, pd in pivot_data.items():
                    print(f"\n  {C}@{alias}{RST} {DIM}(depth {pd['depth']}, via {pd['discovered_via']}){RST}")
                    _print_found(pd["found"])
            else:
                print(f"  {DIM}  No aliases to follow: none of the found profiles declares "
                      f"another handle{RST}")
            # Email addresses written in the bios: checked on Gravatar only,
            # which sends nothing to the address.
            from helix_osint import tree as idtree
            seen_emails = set()
            bio_found = [r for r in results if r.get("found")]
            for pd in pivot_data.values():
                bio_found += pd.get("found") or []
            tree_emails = {}
            for addr in idtree.to_follow(bio_found, seen_emails):
                tree_emails[addr] = _sanitize(await check_email(addr))
            identity_tree = idtree.build(username, results, pivot_data, tree_emails)
            if identity_tree["handles"] or identity_tree["emails"]:
                print(f"\n  {B}Identity tree{RST}  {DIM}({identity_tree['handles']} handle(s), "
                      f"{identity_tree['emails']} email address(es) declared on the profiles){RST}")
                for line in idtree.lines(identity_tree):
                    print(f"  {line}")
                import json
                tp = os.path.join(out, f"{label}_tree.json")
                with open(tp, "w", encoding="utf-8") as f:
                    json.dump(identity_tree, f, indent=1, ensure_ascii=False)
                print(f"  {G}[+]{RST} Tree     -> {tp}")
            print()

    # Email scan
    if email:
        _email_start, _email_started_utc = time.time(), evidence.utc_now()
        if args.holehe:
            print(f"  {C}[*]{RST} holehe deep email scan...")
            from helix_osint.adapters.holehe_adapter import load_with_fallback as holehe_run
            pg = Progress(120)
            email_results = _sanitize(await holehe_run(email, progress_cb=pg.update,
                                                        include_nsfw=getattr(args, "nsfw", False)))
            pg.finish()
        else:
            if directory_rows:
                email_results = []
            else:
                print(f"  {DIM}Email scan: Gravatar only without --holehe{RST}")
                email_results = _sanitize(await check_email(email))

        if directory_rows:
            email_results = _sanitize(email_intel.merge(email_results, directory_rows))
        ef = [r for r in email_results if r.get("found")]
        unchecked = sum(1 for r in email_results if (r.get("error") or "").startswith("not checked"))
        print(f"  {G}[+]{RST} Email: {len(ef)} site(s) with an account for this address"
              + (f"  {DIM}({unchecked} not checked: rate-limited or blocked){RST}" if unchecked else ""))
        for r in ef:
            print(f"  {M}[e]{RST} {r['platform']:<24}{DIM}{r['url']}{RST}")
        if not args.holehe:
            print(f"  {Y}[tip]{RST} {DIM}--holehe checks 120+ platforms by email{RST}")
        print()

        # Its own record, so a username record next to it stays as it was.
        # The sites file lists every site the address was checked on.
        if getattr(args, "record_attempt", False) and email_results:
            email_record = evidence.write(out, f"{label}_email" if username else label, dict(
                username=email, target_type="email", results=email_results,
                platform_map={r["platform"]: {"url": r.get("url", ""),
                                              "source": r.get("source", "")}
                              for r in email_results},
                started=_email_started_utc, finished=evidence.utc_now(),
                wall_seconds=time.time() - _email_start, argv=sys.argv,
                concurrency=0, control=False, pages=None,
                purpose=getattr(args, "purpose", None) or "",
                collector=getattr(args, "collector", None) or ""))

    # Who the accounts probably belong to (no requests)
    who = {}
    if username:
        found_ids = [r for r in results if r.get("found")]
        if email:
            email_intel.tie_pages(found_ids, email)
        everyone = people.with_address(found_ids, [r for r in email_results if r.get("found")], username)
        who = people.group(everyone, username, phash_matches)
        shown = [p for p in who["people"] if len(p["accounts"]) > 1]
        if shown:
            print(f"  {B}People{RST}  {DIM}accounts that are probably one person{RST}")
            for p in shown[:8]:
                print(f"  {G}[{p['sure']}]{RST} {people.headline(p)}: {len(p['accounts'])} accounts")
                for a in p["accounts"][:12]:
                    print(f"      {a['platform']:<22}{DIM}{'; '.join(a['why'])}{RST}")
            print()

    # Identity confidence
    if username:
        identity_counts = score_identity(
            results, username,
            phash_matches=phash_matches, email_results=email_results,
            real_name=real_name, real_name_source=real_name_source,
            subject_countries=resolve_countries(args.location or ""),
            people=who,
        )
        scored = [r for r in results if r.get("identity_confidence")]
        if scored:
            print(f"  {B}Identity confidence{RST}  "
                  f"{G}HIGH {identity_counts['HIGH']}{RST}  "
                  f"{C}MEDIUM {identity_counts['MEDIUM']}{RST}  "
                  f"{DIM}LOW {identity_counts['LOW']}{RST}")
            colour = {"HIGH": G, "MEDIUM": C, "LOW": DIM}
            order  = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
            for r in sorted(scored, key=lambda x: (order[x["identity_confidence"]], x["platform"])):
                g = r["identity_confidence"]
                print(f"  {colour[g]}[{g:<6}]{RST} {r['platform']:<22}"
                      f"{DIM}{'; '.join(r['evidence'])}{RST}")
            if identity_counts["LOW"] and not (identity_counts["HIGH"] or identity_counts["MEDIUM"]):
                tips = [t for t, used in (("--phash", args.phash), ("-e EMAIL", email),
                                          ("--location", args.location)) if not used]
                print(f"  {DIM}  A username match alone does not show these accounts are "
                      f"one person{': add ' + ', '.join(tips) + ' to corroborate' if tips else ''}.{RST}")
            print()

    # What agrees and what disagrees between the accounts (no requests)
    found_now = [r for r in results if r.get("found")] if username else []
    if len(found_now) > 1:
        agreement_data = agreement.pairs(found_now, username, agreement.names_by_platform(profile_names),
                                         phash_matches, avatar_hashes)
        telling = [p for p in agreement_data["pairs"] if p["verdict"] != agreement.WEAK]
        if telling:
            print(f"  {B}Between the accounts{RST}  {DIM}what agrees and what disagrees{RST}")
            colour = {agreement.TIED: G, agreement.DIFFERENT: R, agreement.MIXED: Y}
            for p in telling[:8]:
                print(f"  {colour.get(p['verdict'], DIM)}[{p['verdict']}]{RST} {DIM}{agreement.line(p)}{RST}")
            if len(telling) > 8:
                print(f"  {DIM}  ... +{len(telling) - 8} more pairs in the report{RST}")
            print()

    # Time line of the accounts: creation dates and first archive captures
    if found_now and not getattr(args, "no_timeline", False):
        archive = not getattr(args, "no_archive", False)
        print(f"  {C}[*]{RST} Time line: dates from the sites that publish them"
              f"{' and the Internet Archive' if archive else ''}...")
        timeline_data = await timeline.run(found_now, wayback_data if args.wayback else None,
                                           archive=archive)
        for e in timeline_data.get("events", []):        # onto each account, for every format
            key = "account_made" if e["event"] == timeline.MADE else "first_archived"
            for r in found_now:
                if r["platform"] == e["platform"]:
                    r[key] = e["date"]
        tl_lines = timeline.lines(timeline_data, limit=12)
        if tl_lines:
            print(f"  {B}Time line{RST}  {DIM}{timeline_data['note']}{RST}")
            for tl in tl_lines:
                print(f"  {DIM}  {tl}{RST}")
        else:
            print(f"  {DIM}  No dates: none of these sites publishes one, and none was archived{RST}")
        if timeline_data.get("not_checked"):
            print(f"  {DIM}  Not dated: {len(timeline_data['not_checked'])} account(s) whose site or "
                  f"the archive gave no answer{RST}")
        print()

    # Relationship map (declared only: no extra requests)
    relationships = build_relationships(results, username or "", github_intel) if username else []
    unconfirmed = unconfirmed_declarations(results, username) if username else 0
    if unconfirmed and not relationships:
        print(f"  {DIM}Relationships: {unconfirmed} declaration(s) on accounts not yet tied to "
              f"the subject: not mapped. Corroborate the accounts (--phash, -e) to include them.{RST}\n")
    if relationships:
        print(f"  {B}Relationships{RST}  {DIM}declared by the subject's own accounts: "
              f"never inferred{RST}")
        for e in relationships[:15]:
            print(f"  {C}[<->]{RST} {edge_line(e)}")
        if len(relationships) > 15:
            print(f"  {DIM}  ... +{len(relationships)-15} more in the report{RST}")
        print()

    # Phone number (only with --phone): offline facts, accounts that show it,
    # and with --breach the breach lists. Nothing is ever sent to the number.
    phone_report = {}
    front(True)
    if phone_info:
        print(f"  {B}Phone{RST}  {phone_info['number']}: {phonelib.describe(phone_info)}")
        showing = sorted(r["platform"] for r in results if r.get("found") and r.get("shows_phone"))
        if username:
            print(f"  {DIM}  {'Shown on: ' + ', '.join(showing) if showing else 'None of the accounts found shows this number'}{RST}")
        phone_breaches = []
        if args.breach:
            from helix_osint.adapters.breachdb import check_phone, format_lines as _phone_lines
            phone_breaches = await check_phone(phone_info["_e164"], shown_as=phone_info["number"])
            for v in phone_breaches:
                lines = _phone_lines(v, limit=8)
                print(f"  {R if v['exposed'] else (G if v['exposed'] is False else Y)}"
                      f"[{'!' if v['exposed'] else '-'}]{RST} {lines[0]}")
                for line in lines[1:]:
                    print(f"  {DIM}  {line}{RST}")
        print(f"  {DIM}  {phonelib.LEAD_NOTE}{RST}\n")
        phone_report = {**{k: v for k, v in phone_info.items() if not k.startswith("_")},
                        "shown_on": showing, "breaches": phone_breaches}

    # Breach sweep + Robin dark-web leads (approved identifiers only)
    breach_verdicts = [];  darkweb = {}
    if args.breach or args.darkweb:
        approved, held_back = approved_identifiers(email, username, results, github_intel,
                                                   real_name, real_name_source)
        for why in held_back:
            print(f"  {DIM}  not queried: {why}{RST}")
        if args.breach or approved["emails"]:
            from helix_osint.adapters.breachdb import check_identifiers, format_lines
            if approved["emails"]:
                print(f"  {C}[*]{RST} Breach sweep: {', '.join(approved['emails'])}...")
                breach_verdicts = await check_identifiers(approved["emails"])
                for v in breach_verdicts:
                    colour = R if v["exposed"] else (G if v["exposed"] is False else Y)
                    lines = format_lines(v, limit=8)
                    print(f"  {colour}[{'!' if v['exposed'] else '-'}]{RST} {lines[0]}")
                    for line in lines[1:]:
                        print(f"  {DIM}  {line}{RST}")
                print(f"  {DIM}  Breach hits confirm an identifier leaked, not who owns it.{RST}\n")
            elif args.breach and not phone_info:
                print(f"  {Y}[!]{RST} --breach needs an email: pass -e, or confirm a GitHub "
                      f"account that exposes one\n")
        if args.darkweb:
            from helix_osint.modules.robin import run as robin_run
            print(f"  {C}[*]{RST} Robin: Ahmia .onion search for "
                  f"{', '.join(repr(t) for t in approved['terms'])}...")
            darkweb = await robin_run(approved["terms"], approved["emails"],
                                      ai_provider=args.ai, breach_verdicts=breach_verdicts)
            for blk in darkweb["ahmia"]:
                if blk["status"] != "ok":
                    if blk["status"] == "skipped":
                        print(f"  {DIM}  Ahmia '{blk['term']}': skipped: {blk['detail']}{RST}")
                    else:
                        print(f"  {Y}[!]{RST} Ahmia '{blk['term']}': {blk['detail']}: not checked")
                    continue
                note = f" {DIM}({blk['dropped']} unconfirmed match(es) dropped: term not in title or description){RST}" if blk["dropped"] else ""
                print(f"  {M}[onion]{RST} '{blk['term']}': {len(blk['hits'])} lead(s){note}")
                for h in blk["hits"][:5]:
                    print(f"  {DIM}    {h['onion']}  {h['title'][:60]}"
                          f"{'  seen ' + h['last_seen'] if h['last_seen'] else ''}{RST}")
            an = darkweb.get("analysis")
            if an:
                if an.get("error"):
                    print(f"  {Y}[!]{RST} AI analysis: {an['error']}")
                elif an.get("skipped"):
                    print(f"  {DIM}    AI analysis: {an['skipped']}{RST}")
                elif an.get("findings"):
                    print(f"  {G}[+]{RST} AI analysis ({an.get('model')}): cited findings only:")
                    for f in an["findings"]:
                        print(f"  {DIM}    [{f['confidence']}] {f['statement']} "
                              f"[{', '.join(f['sources'])}]{RST}")
                if an.get("rejected"):
                    print(f"  {DIM}    {an['rejected']} uncited statement(s) discarded{RST}")
            print(f"  {DIM}  Dark-web hits are leads: a page naming a handle is not "
                  f"proof the subject wrote it.{RST}\n")

    # Self-check: what the person can do about each account found
    self_check = {}
    if getattr(args, "me", False):
        from helix_osint import mine
        mine_found = [r for r in results + email_results if r.get("found")]
        guide = await mine.load_guide()
        with_link = mine.attach(mine_found, guide)
        counts = evidence.summarise(results + email_results)
        page_path = os.path.join(out, f"{label}_my_accounts.html")
        with open(page_path, "w", encoding="utf-8") as f:
            f.write(mine.page(username or "", email or "", mine_found, counts["answered"],
                              counts["unanswered"],
                              breaches=breach_verdicts if (args.breach and email) else None,
                              when=evidence.utc_now()[:10]))
        print(f"  {B}Your accounts{RST}  {DIM}{len(mine_found)} found; {with_link} with a deletion page "
              f"on record ({mine.GUIDE_NAME}){RST}")
        for line in mine.terminal_lines(mine_found):
            print(f"  {DIM if line.startswith('    ') else ''}{line}{RST}")
        if not guide:
            print(f"  {Y}[!]{RST} {DIM}The deletion guide could not be fetched: the page gives the "
                  f"erasure request for every account instead.{RST}")
        no_link = [r for r in mine_found if not r.get("delete")]
        if no_link:
            letter_path = os.path.join(out, f"{label}_erasure_request.txt")
            with open(letter_path, "w", encoding="utf-8") as f:
                f.write(mine.erasure_request(username or email, no_link))
            print(f"  {G}[+]{RST} Erasure request for the {len(no_link)} other(s) -> {letter_path}")
        print(f"  {G}[+]{RST} {B}Your page{RST} -> {page_path}\n")
        self_check = {"page": page_path, "accounts": len(mine_found), "with_deletion_page": with_link,
                      "guide": mine.GUIDE_NAME if guide else None}

    # Watch: add this scan to the username's history and say what changed
    watch_report = {}
    if username and getattr(args, "watch", False):
        from helix_osint import watch
        try:
            sealed, prev, changes, wpath = watch.record(
                out, label, watch.snapshot(username, results, platform_map, _started_utc, len(left_out),
                                           purpose=getattr(args, "purpose", None) or ""))
            count = len(watch.load_history(wpath))
            print(f"  {B}Watch{RST}  {DIM}{wpath}{RST}")
            for line in watch.summary_lines(sealed, prev, changes, count):
                colour = G if line.startswith("[new]") else R if line.startswith("[removed]") else \
                    C if line.startswith("[changed]") else DIM
                print(f"  {colour}{line}{RST}")
            print(f"  {DIM}Snapshot hash {sealed['hash']}{RST}\n")
            watch_report = {"history": wpath, "snapshots": count, "snapshot_hash": sealed["hash"],
                            "compared_with": prev["taken_utc"] if prev else None, "changes": changes}
            notify_url = getattr(args, "notify", None)
            if notify_url:
                from helix_osint import notify
                if notify.should_send(changes, getattr(args, "notify_always", False)):
                    why = await notify.send(notify_url, notify.payload(
                        notify_url, username, changes, sealed["hash"], prev["taken_utc"],
                        purpose=getattr(args, "purpose", None) or ""))
                    if why:
                        print(f"  {Y}[!]{RST} {DIM}Alert not sent: {why}.{RST}\n")
                    else:
                        print(f"  {G}[+]{RST} {DIM}Alert sent to the {notify.summary(notify_url)}.{RST}\n")
                    watch_report["alert"] = {"sent": not why, "why": why or None}
                else:
                    print(f"  {DIM}No alert: {'first snapshot' if prev is None else 'no new, removed or changed account'}.{RST}\n")
        except ValueError as e:
            print(f"  {R}[!] Watch history not added to: {e}{RST}\n")

    front(False)

    # PDF/HTML Report
    if getattr(args,'report',False):
        _st = _scan_start if '_scan_start' in dir() else time.time()
        rp = generate_pdf_report(
            username=username or "", results=results, output_dir=out,
            email=email, email_results=email_results,
            wayback_data=wayback_data, github_intel=github_intel,
            crt_data=crt_data, paste_data=paste_data,
            phash_matches=phash_matches, pivot_data=pivot_data,
            breach_verdicts=breach_verdicts, darkweb=darkweb,
            relationships=relationships,
            scan_time=time.time()-_st, who=who, directories=directory_rows,
            address=email_intel.facts_line(address_facts) if address_facts else "",
            purpose=evidence.one_line(getattr(args, "purpose", None)),
        )
        print(f"  {G}[+]{RST} {B}Report{RST}   -> {rp['html']}")
        if rp.get('pdf'):
            print(f"  {G}[+]{RST} {B}PDF{RST}      -> {rp['pdf']}")
        elif not HAS_WEASYPRINT:
            print(f"  {Y}[!]{RST} {DIM}pip install weasyprint for PDF output{RST}")

    # Graph
    gpath = os.path.join(out, f"{label}_graph.html")
    generate_graph(
        username=username or "", results=results, output_path=gpath,
        email=email, email_results=email_results,
        pivot_data=pivot_data, phash_matches=phash_matches,
        relationships=relationships, breach_verdicts=breach_verdicts,
        darkweb=darkweb, left_out=len(left_out), agreement=agreement_data, who=who,
    )
    print(f"  {G}[+]{RST} {B}Graph{RST}    -> {gpath}")

    # Reports
    all_r = results + email_results
    fmt   = args.format.lower()
    # Enrich JSON report with new intel
    intel_bundle = {
        "wayback":     wayback_data,
        "github_deep": github_intel,
        "crt":         {k: v for k, v in crt_data.items() if k != "all_domains"},
        "paste":       paste_data,
        "location":    {
            "subject":   args.location or "",
            "conflicts": loc_conflicts,
        },
        "identity_confidence": identity_counts,
        "people":        who,
        "email":         {"directories": directory_rows, "address": address_facts,
                          "usernames": email_intel.usernames(email) if email else [],
                          "username_from": guessed_from},
        "email_guesses": email_guesses,
        "relationships": relationships,
        "identity_tree": identity_tree,
        "agreement":     agreement_data,
        "timeline":      timeline_data,
        "breaches":      breach_verdicts,
        "darkweb":       darkweb,
        "watch":         watch_report,
        "self_check":    self_check,
        "phone":         phone_report,
        "purpose":       evidence.one_line(getattr(args, "purpose", None)) or evidence.PURPOSE_NOT_STATED,
        "sites_left_out": {"count": len(left_out),
                           "list_updated_utc": off_list.get("updated_utc", ""),
                           "sites": left_out},
    }
    if fmt in ("json","all"): print(f"  {G}[+]{RST} JSON     -> {save_json(label, all_r, out, extra=intel_bundle)}")
    if fmt in ("csv", "all"): print(f"  {G}[+]{RST} CSV      -> {save_csv(label, all_r, out, extra=intel_bundle)}")
    if fmt in ("txt", "all"): print(f"  {G}[+]{RST} Text     -> {save_txt(label, all_r, out, extra=intel_bundle)}")
    if fmt in ("stix", "all"):
        from helix_osint import stix
        for target, kind, rs in ((username, "username", results), (email, "email", email_results)):
            if target and rs:
                sp = stix.save(label if kind == "username" or not username else f"{label}_email",
                               target, kind, rs, out, purpose=getattr(args, "purpose", None) or "",
                               who=who if kind == "username" else None)
                print(f"  {G}[+]{RST} STIX 2.1 -> {sp}")
    print()

    for rec in (record, email_record):
        if rec:
            _print_record(rec)

    if username and live_view is not None and live_view.mode != "quiet":
        for line in summary_lines([r for r in results if r.get("found")], _tally(results),
                                  live_view.step_times, time.time() - _scan_start,
                                  color=live_view.color):
            print(line)
        print()

    if getattr(args, "dossier", False):
        from helix_osint import dossier
        d = dossier.build(out, label, _dossier_since, getattr(args, "purpose", None) or "",
                          results, email_results, relationships, identity_tree, record, who=who,
                          directories=directory_rows, email=email or "")
        print(f"  {G}[+]{RST} Dossier  -> {d['zip']}  {DIM}({d['files']} files; folder "
              f"{d['folder']}){RST}")
        print(f"  {DIM}      Manifest SHA-256 {d['manifest_sha256']}. Check it any time: "
              f"helix-osint --verify-dossier {d['zip']}{RST}\n")

    if stage:
        files = {"graph": gpath, "folder": out}
        if getattr(args, "report", False):
            files["report"] = rp["html"]
        stage.finish(screen.view(
            username=username or "", email=email or "", people=who,
            found=[r for r in results if r.get("found")] + ([] if username else [r for r in email_results if r.get("found")]),
            summary=evidence.summarise(results if username else email_results), tally=_tally(results),
            seconds=time.time() - _scan_start, directories=directory_rows,
            address=email_intel.facts_line(address_facts) if address_facts else "", files=files,
            guessed_from=guessed_from, quick=getattr(args, "quick", False),
            timeline=timeline.lines(timeline_data, limit=40) if timeline_data.get("events") else []))
    elif not args.no_browser and not getattr(args, "json_out", False):
        webbrowser.open(f"file://{os.path.abspath(gpath)}")

    report = machine_report(username, email, results, email_results, left_out,
                            getattr(args, "purpose", None))
    if identity_tree:
        report["tree"] = identity_tree
    if timeline_data:
        report["timeline"] = timeline_data
    if agreement_data:
        report["agreement"] = agreement_data
    if who:
        report["people"] = who
    if directory_rows:
        report["directories"] = directory_rows
    if guessed_from:
        report["username_from"] = guessed_from
    return report


def username_for(rows: list, facts: dict, email: str, tokens=None) -> tuple:
    """(username, why) worth looking for when only an address was given: the
    one its owner uses in a directory, else what the address itself suggests
    unless that is a common name, a shared mailbox or a throwaway."""
    from helix_osint import leftout, rarity
    for name in email_intel.owner_usernames(rows):
        if validate_username(name)[0] and not leftout.is_left_out(name, tokens):
            return name, f"Username {name}: the owner of {email} uses it."
    if facts.get("throwaway") or facts.get("shared_mailbox") or facts.get("relay"):
        return "", ""
    for u in email_intel.usernames(email)[:1]:
        if u["level"] != rarity.COMMON and not leftout.is_left_out(u["username"], tokens):
            return u["username"], (f"Username {u['username']}: a guess from the address. Only accounts tied to the "
                                   f"address below are known to be its owner's.")
    return "", ""


class OneScreen:
    """Runs a scan behind one status line and shows the answer at the end."""

    def __init__(self, args, real):
        self.args = args
        self.real = real
        self.accessible = bool(getattr(args, "accessible", False))
        raw = screen.raw_stream(real)
        self.pen = screen.Pen(screen.pick_theme(raw, getattr(args, "theme", None) or ""),
                              links=screen._links_work(raw) and not self.accessible)
        mode = choose_mode(raw, getattr(args, "plain", False) or self.accessible, getattr(args, "quiet", False))
        self.live = LiveView(raw, mode=mode, compact=True, color=bool(self.pen.codes[0]) and mode == "live")
        self.behind = screen.Backstage(on_step=self.live.status)
        self.front_text = []
        self.view = None
        self._mark = None

    def front(self, on: bool) -> None:
        """Output between front(True) and front(False) was asked for by name
        (--watch, --breach, --phone, --me): shown under the result."""
        if on:
            self._mark = len(self.behind.text)
        elif self._mark is not None:
            self.front_text += self.behind.text[self._mark:]
            self._mark = None

    def start(self, username: str, total: int, controls: int):
        old = self.live
        old._clear()
        self.live = LiveView(old.out, mode=old.mode, compact=True, color=old.color, controls=controls,
                             verify=lambda r: _live_verdict(r, username))
        self.behind.on_step = self.live.status
        self.live.say(f"Looking for {username} on {total:,} sites, best known first.")
        if not netconfig.get_proxy():
            self.live.say("The sites see your IP address. --tor or --proxy hides it.")
        return self.live

    def finish(self, view: dict) -> None:
        self.view = view

    def print(self, lines) -> None:
        out = self.live.out
        out.write("\n".join(lines) + "\n")
        out.flush()

    def show(self) -> None:
        self.live._clear()
        v = self.view
        v["log"] = self.behind.log()
        # The result says itself how many sites gave no answer.
        v["notes"] = [n for n in dict.fromkeys(self.behind.notes) if "gave no clear answer" not in n]
        interactive = (screen.is_terminal(self.live.out) and screen.is_terminal(sys.stdin)
                       and not getattr(self.args, "no_menu", False))
        width = screen.width_of()
        if self.accessible:
            self.print(screen.spoken(v))
        else:
            self.print(screen.result(v, width, self.pen))
        asked = [x for x in self.front_text if x.strip()]
        if asked:
            self.print([""] + [y for x in asked for y in screen.fit(x, width)])
        if not screen.is_terminal(self.live.out):
            # Nobody can open a list in a file or a pipe: print them.
            self.print(screen.full_lists(v, 200, self.pen))
        self.print([""] + screen.fit(f"  Files: {os.path.relpath(v['files']['folder'])}", width))
        if interactive:
            screen.Menu(v, self.live.out, self.pen, accessible=self.accessible,
                        open_file=lambda path: webbrowser.open(f"file://{os.path.abspath(path)}")).run()
        elif screen.is_terminal(self.live.out):
            self.print(["  Every account with its address: add --full"])


async def one_screen(args):
    stage = OneScreen(args, sys.stdout)
    real, sys.stdout = sys.stdout, stage.behind
    report = None
    try:
        report = await _scan(args, stage)
    except SystemExit:
        stage.live._clear()
        stage.print(stage.behind.last_words())
        raise
    except BaseException:
        stage.live._clear()
        raise
    finally:
        sys.stdout = real
    stage.show()
    return report


JSON_SCHEMA = "helix.cli.v1"


def machine_report(username, email, results, email_results, left_out, purpose) -> dict:
    """What --json prints: the confirmed accounts and the counts, nothing
    else. One object, stable keys, plain values."""
    def account(r):
        return {"platform": r.get("platform", ""), "url": r.get("url", ""),
                "category": r.get("category", ""), "source": r.get("source", ""),
                # HIGH, MEDIUM or LOW: how strongly the account is tied to the
                # other accounts found. LOW means the same name, nothing more.
                "confidence": r.get("identity_confidence") or "LOW",
                "evidence": list(r.get("evidence") or []),
                "kind": r.get("target_type", "username")}
    every = list(results) + list(email_results)
    counts = evidence.summarise(every)
    return {
        "schema": JSON_SCHEMA,
        "tool": {"name": "Helix", "version": __version__},
        "username": username or "",
        "email": email or "",
        "purpose": evidence.one_line(purpose) or evidence.PURPOSE_NOT_STATED,
        "summary": {"attempted": counts["attempted"], "answered": counts["answered"],
                    "found": counts["found"], "unanswered": counts["unanswered"],
                    "unanswered_by_reason": counts["unanswered_by_reason"],
                    "left_out": len(left_out)},
        "accounts": [account(r) for r in sorted(every, key=lambda x: str(x.get("platform", "")).lower())
                     if r.get("found")],
        "unconfirmed": [{"platform": r.get("platform", ""), "url": r.get("url", "")}
                        for r in every if r.get("unconfirmed")],
    }


async def learn_site(args) -> int:
    """helix --learn URL: work out a site's rule and save it as one line."""
    from helix_osint import learn as learner
    url = args.learn.strip()
    if args.known:
        ok, msg = validate_username(args.known.strip().lstrip("@"))
        if not ok:
            print(f"{R}[!] --known: {msg}{RST}\n"); return 1
    print(f"  {C}[*]{RST} Learning {url}")
    result = await learner.learn(url, known=(args.known or "").strip().lstrip("@") or None,
                                 name=args.site_name)
    for step in result.steps:
        print(f"  {DIM}    {step}{RST}")
    if not result.ok:
        print(f"  {Y}[!]{RST} Nothing learned: {result.why}.\n")
        return 1
    path = sources.save_own(result.name, result.pdef, getattr(args, "sites_file", None))
    print(f"  {G}[+]{RST} Saved as {B}{result.name}{RST} in {path}. Your scans include it from now on.")
    print(f"  {DIM}    To offer it to everyone, add this line to helix_osint/data/sites.json "
          f"in a pull request:{RST}")
    print(f"  {result.line()}\n")
    return 0


async def test_sites(args) -> int:
    """helix --test-site FILE: the daily site check for one or more site
    definitions, before they are offered to everyone."""
    from helix_osint import learn as learner
    try:
        sites = learner.read_definitions(args.test_site)
    except (OSError, ValueError) as e:
        print(f"{R}[!] --test-site: {e}{RST}\n"); return 2
    known = (args.known or "").strip().lstrip("@") or None
    if known:
        ok, msg = validate_username(known)
        if not ok:
            print(f"{R}[!] --known: {msg}{RST}\n"); return 2
    failed = 0
    for name, pdef in sites.items():
        print(f"  {C}[*]{RST} Testing {B}{name}{RST}")
        result = await learner.test_site(name, pdef, known=known if len(sites) == 1 else None)
        for passed, text in result["steps"]:
            print(f"      {G + 'pass' if passed else R + 'fail'}{RST}  {text}")
        if result["ok"]:
            print(f"  {G}[+]{RST} {name} works. Line for helix_osint/data/sites.json:")
            print(f"  {result['line']}\n")
        else:
            failed += 1
            print(f"  {Y}[!]{RST} {name} does not pass yet.\n")
    return 1 if failed else 0


def _run_for_a_program(args) -> int:
    """--json: everything a person would read goes to stderr, and standard
    output carries exactly one JSON object, written when the scan is over.
    A scan that could not run still prints an object, with "error"."""
    import json
    out = sys.stdout
    sys.stdout = sys.stderr
    code, report = 0, None
    try:
        report = asyncio.run(run(args))
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else 1
    except KeyboardInterrupt:
        code = 130
    finally:
        sys.stdout = out
    if not isinstance(report, dict):
        why = {3: "the name is on the left-out list", 130: "interrupted"}.get(
            code, "the scan did not run; the reason is on standard error")
        report = {"schema": JSON_SCHEMA, "tool": {"name": "Helix", "version": __version__},
                  "error": why, "exit_code": code or 1, "accounts": [], "unconfirmed": []}
        code = code or 1
    out.write(json.dumps(report, ensure_ascii=False) + "\n")
    out.flush()
    return code


SHORT_HELP = """Helix {version}: find a username or an email address, and who is behind it.

  {prog} jane                    every site, best known first
  {prog} jane@example.com        an email address
  {prog} jane jane@example.com   both, tied together
  {prog} jane --quick            only the best-known sites, under a minute
  {prog} --compare jane jane_roe    are they one person?
  {prog} jane --variants 5       likely other spellings
  {prog} --input-file names.txt  many names

  --report        a report to keep or print
  --watch         what changed since last time
  --breach        is the email address in known leaks
  --me            check yourself, with where to delete
  --tor           hide where you are
  --full          every step and every account in the terminal
  --accessible    for screen readers; remembered
  --theme NAME    normal, contrast, colorblind, none; remembered

  {prog} --help-all              every option
  https://github.com/thalha-a9/helix

Look up people only with a lawful reason."""


def _targets(args) -> tuple:
    """(usernames, emails) from the plain names and -u and -e."""
    names, mails = [], []
    for t in list(args.target or []) + [args.username, args.email]:
        t = (t or "").strip()
        if t and "@" in t.lstrip("@"):
            mails.append(t)
        elif t:
            names.append(t.lstrip("@"))
    return list(dict.fromkeys(names)), list(dict.fromkeys(mails))


async def _many(args, names: list) -> int:
    """--compare, --variants, --input-file and several names."""
    import json
    from helix_osint import many
    say = (lambda *a: print(*a, file=sys.stderr)) if args.json_out else print
    for n in names:
        ok, why = (validate_email if "@" in n else validate_username)(n)
        if not ok and not args.input_file:
            print(f"{R}[!] {n}: {why}{RST}\n", file=sys.stderr if args.json_out else sys.stdout)
            return 1
    width = screen.width_of()
    flags = {s: bool(getattr(args, s)) for s in sources.SOURCES}
    if not any(flags.values()):
        flags = dict.fromkeys(flags, True)
    say("  Loading the site lists...")
    pm = await many.site_map(flags, quick=not args.all_sources, nsfw=args.nsfw)
    purpose = args.purpose or ""
    say(f"  {screen.many(len(names), 'name')}, {len(pm):,} sites each"
        + ("" if args.all_sources else " (the best known; --all asks every site)") + ".")

    def lines(text, indent=2):
        for x in screen.fit(" " * indent + text, width):
            say(x)
    try:
        if args.compare:
            out = await many.compare(*args.compare, pm, purpose=purpose)
            say(f"\n  {B}{out['a']} and {out['b']}: {out['verdict'].upper()}{RST}")
            lines(out["names"])
            for t in out["ties"][:12]:
                lines(f"{t['a']} ({out['a']}) and {t['b']} ({out['b']}): {'; '.join(t['agrees'])}", 4)
            for t in out["against"][:5]:
                lines(f"But {t['a']} ({out['a']}) and {t['b']} ({out['b']}): {'; '.join(t['differs'])}", 4)
            if not out["ties"]:
                lines(f"{out['accounts'][out['a']]} and {out['accounts'][out['b']]} accounts compared. "
                      "This does not show they are two people: most profiles say nothing.")
        elif args.variants:
            def one(c):
                lines(f"{c['b']}: {screen.many(c['accounts'][c['b']], 'account')}, {c['verdict']}")
                for t in c["ties"][:3]:
                    lines(f"{t['b']}: {'; '.join(t['agrees'])} (with {t['a']} of {c['a']})", 6)
            out = await many.variants(names[0], args.variants, pm, purpose=purpose, on_done=one)
        else:
            def one(row):
                text = f"{row['name']}: {screen.many(row['accounts'], 'account')}" if row["status"] == "ok" \
                    else f"{row['name']}: {row['status']}"
                lines(text + (f", {screen.many(row['groups'], 'group')}. {row['largest']}" if row["groups"] else ""))
            rows = await many.batch(names, pm, purpose=purpose, on_done=one, directories=not args.no_directories)
            base = os.path.realpath(args.output or os.path.join("results", "names"))
            if not output_within_cwd(base):
                print(f"{R}[!] --output path must be within current directory{RST}"); return 1
            files = many.save_batch(rows, base)
            say()
            for path in files.values():
                lines(f"Saved {os.path.relpath(path)}")
            out = {"schema": many.SCHEMA, "names": [{k: v for k, v in r.items() if k != "report"} for r in rows],
                   "files": files}
    except api_left_out() as e:
        print(f"  {Y}[!]{RST} {e}\n", file=sys.stderr if args.json_out else sys.stdout)
        return 3
    if args.json_out:
        print(json.dumps(out, ensure_ascii=False))
    return 0


def api_left_out():
    from helix_osint.api import LeftOut
    return LeftOut


def _prog_name() -> str:
    """'helix-osint' or 'helix', whichever command the user typed."""
    name = os.path.basename(sys.argv[0] or "")
    return name if name in ("helix", "helix-osint") else "helix"


def main():
    _check_deps()  # check at CLI entry, not import time
    from helix_osint.termsafe import install as _safe_terminal
    _safe_terminal()
    p = argparse.ArgumentParser(
        prog=_prog_name(),
        allow_abbrev=False,       # "--prox" would slip past credential redaction
        add_help=False,
        description=f"Helix v{__version__}: OSINT Identity Mapper",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
AI Providers (--ai):
  claude      Claude Sonnet 5.5          (ANTHROPIC_API_KEY)
  openrouter  Nemotron 3.5 Super, free (OPENROUTER_API_KEY: openrouter.ai)
  nvidia      Nemotron 3.5 Super, free (NVIDIA_API_KEY    : build.nvidia.com)
  HELIX_AI_MODEL=<model id> picks another model when a default is retired.

Examples:
  python helix.py -u johndoe
  python helix.py -u johndoe --wayback --crt --paste
  python helix.py -u johndoe --wmn --ai openrouter
  python helix.py -u johndoe --pivot --phash
  python helix.py -u johndoe -e email@x.com --breach --holehe
  python helix.py -u johndoe --wmn --sherlock --wayback --crt --paste --pivot --phash --format all
  python helix.py -u johndoe --report              # PDF/HTML investigation report
  python helix.py -u johndoe --email-permute       # generate likely emails + check with holehe

Operational security:
  python helix.py -u johndoe --tor                 # route every probe over local Tor
  python helix.py -u johndoe --proxy socks5://127.0.0.1:1080
  python helix.py -u johndoe --location "Wellington, New Zealand"
        """
    )
    p.add_argument("target", nargs="*", metavar="NAME_OR_EMAIL",
                   help="A username, an email address, or one of each. Asks every site, best known "
                        "first. Several names are scanned one after the other")
    p.add_argument("-h", "--help",       action="store_true", help="The short help")
    p.add_argument("--help-all",         action="store_true", dest="help_all", help="This page: every option")
    p.add_argument("-u","--username",    default=None,
                   help="A username. Without a source option (--all, --wmn, ...) only the built-in sites are asked")
    p.add_argument("-e","--email",       default=None, help="An email address")
    p.add_argument("--quick",            action="store_true",
                   help="Only the best-known sites: built in, listed by several databases, or picked by hand "
                        "(about 860). Under a minute")
    p.add_argument("--compare", nargs=2, default=None, metavar=("A", "B"),
                   help="Do two usernames belong to one person? Compares what their accounts say")
    p.add_argument("--variants", type=int, default=None, metavar="N",
                   help="Also look for the N most likely other spellings of the username, and say which "
                        "lead to accounts tied to it")
    p.add_argument("--input-file", default=None, dest="input_file", metavar="FILE",
                   help="Scan every username or address in FILE, one per line, and save one table")
    p.add_argument("--no-directories", action="store_true", dest="no_directories",
                   help="With an email address: do not ask the public directories (Gravatar, GitHub, ORCID, "
                        "Launchpad, PGP key servers, mailing lists)")
    p.add_argument("--email-only", action="store_true", dest="email_only",
                   help="With only an email address: do not look for the username it points to")
    p.add_argument("--no-compare", action="store_true", dest="no_compare",
                   help="Do not read each site's test account to tell the site's words from the person's: one "
                        "request less per found account, less certain names and bios")
    p.add_argument("--full", action="store_true",
                   help="Print every step, every account and every reason in the terminal, as Helix 6 did")
    p.add_argument("--no-menu", action="store_true", dest="no_menu",
                   help="Do not ask what to open after the result")
    p.add_argument("--accessible", action="store_true",
                   help="For screen readers: whole sentences, one fact per line, nothing redrawn, no columns. "
                        "Remembered until --not-accessible")
    p.add_argument("--not-accessible", action="store_true", dest="not_accessible",
                   help="Stop using --accessible")
    p.add_argument("--theme", default=None, choices=sorted(screen.THEMES),
                   help="Colours: normal, contrast (bold only), colorblind (blue and yellow), none. Remembered. "
                        "NO_COLOR is honoured")
    p.add_argument("--providers",        action="store_true",
                   help="List which --ai providers are set up and exit")

    g = p.add_argument_group("platform sources")
    g.add_argument("--all",             action="store_true",  dest="all_sources",
        help="Full coverage: builtin + WhatsMyName + Sherlock + Maigret databases + fediverse servers (about 23,000 sites; a few minutes on a fast link, about 10 on a slow one)")
    g.add_argument("--no-control",      action="store_true",  dest="no_control",
        help="Skip the control probe that discards platforms which also 'find' a random "
             "nonexistent username (faster, but lets catch-all pages through)")
    g.add_argument("--controls",        type=int, default=None, metavar="N",
        help=f"Made-up names checked against every hit (default {DEFAULT_CONTROLS}, at least 3). "
             "A short name always gets one of its own length; more catch sites that answer "
             "only some names")
    g.add_argument("--learn",           default=None, metavar="URL",
        help="Learn a new site from its profile address, with {username} where the name "
             "goes: \"https://example.com/u/{username}\". Helix works out the rule, proves "
             "it with the control probe and saves the site to your list")
    g.add_argument("--known",           default=None, metavar="NAME",
        help="With --learn: an account that exists on the site. Without it Helix tries "
             "common names until one exists. With --test-site: the account to look for")
    g.add_argument("--test-site",       default=None, metavar="FILE", dest="test_site",
        help="Test site definitions before offering them: the daily site check for each site "
             "in FILE (one site, or several as in sites.json). Made-up names must get a clear "
             "'no such user' and the known account must be found and pass the control probe")
    g.add_argument("--site-name",       default=None, metavar="NAME", dest="site_name",
        help="With --learn: what to call the site (default: its host name)")
    g.add_argument("--sites-file",      default=None, metavar="FILE", dest="sites_file",
        help="Your own site list (default ~/.config/helix/sites.json, or $HELIX_SITES): "
             "--learn saves to it and every scan reads it")
    g.add_argument("--include-off",     action="store_true",  dest="include_off",
        help="Also scan the sites the daily site check switched off (dead or broken on "
             "3 checks in a row). They are left out by default and the scan says how many")
    g.add_argument("--as-browser",      action="store_true",  dest="as_browser",
        help="Browser mode (needs pip install \"helix-osint[browser]\"): the few sites that read "
             "the TLS fingerprint (Instagram, Facebook, X, TikTok and others) are asked with "
             "Chrome's fingerprint and User-Agent. Off by default: Helix names itself")
    g.add_argument("--no-recover",      action="store_true",  dest="no_recover",
        help="Skip the second attempt for sites that gave no clear answer (rate limits, "
             "bot checks, server errors). Faster, but fewer sites answer")
    g.add_argument("--concurrency",     type=int, default=None, metavar="N",
        help=f"Probes in flight at once (default: 20 to 60 scaled to the scan size, "
             f"max {MAX_CONCURRENCY}). Higher is faster on big databases; the sites "
             f"see the same requests either way, just sooner")
    g.add_argument("--wmn",             action="store_true")
    g.add_argument("--wmn-timeout",     type=int,default=30,  dest="wmn_timeout",
        help="Seconds to wait for the WhatsMyName database download (default 30)")
    g.add_argument("--sherlock",        action="store_true")
    g.add_argument("--sherlock-timeout",type=int,default=30,  dest="sherlock_timeout",
        help="Seconds to wait for the Sherlock database download (default 30)")
    g.add_argument("--maigret",         action="store_true",  help="Load Maigret database (github.com/soxoj/maigret)")
    g.add_argument("--fediverse",       action="store_true",
        help="Check about 3,900 Mastodon, Misskey, Lemmy and PeerTube servers, each its own site (live-tested list)")
    g.add_argument("--maigret-timeout", type=int,default=30,  dest="maigret_timeout",
        help="Seconds to wait for the Maigret database download (default 30)")
    g.add_argument("--maigret-engine",  action="store_true",  dest="maigret_engine",
        help="Run the installed Maigret engine as a lead source, every hit is "
             "re-fetched and verified by Helix before it is reported (pip install maigret)")
    g.add_argument("--maigret-top",     type=int,default=500, dest="maigret_top",
        help="Sites the Maigret engine checks, by popularity rank (default 500)")

    g2 = p.add_argument_group("intelligence modules")
    g2.add_argument("--wayback",        action="store_true",  help="Wayback Machine: profile history + archived bios")
    g2.add_argument("--no-timeline",    action="store_true",  dest="no_timeline",
                    help="No time line: do not ask the sites that publish account dates, nor the "
                         "Internet Archive")
    g2.add_argument("--no-archive",     action="store_true",  dest="no_archive",
                    help="Time line without the Internet Archive (the archive learns which "
                         "profiles were looked at; it never contacts the person)")
    g2.add_argument("--crt",            action="store_true",  help="Certificate Transparency: find owned domains")
    g2.add_argument("--paste",          action="store_true",  help="Paste Intelligence: Gists + Pastebin mentions")
    g2.add_argument("--breach",         action="store_true",
                    help="Breach sweep of confirmed emails: XposedOrNot, plus Have I Been Pwned "
                         "when HIBP_API_KEY is set (metadata only)")
    g2.add_argument("--darkweb", "--robin", action="store_true", dest="darkweb",
                    help="Robin dark-web leads: Ahmia .onion search for the subject + breach "
                         "sweep; with --ai, a cited analysis of the results")
    g2.add_argument("--holehe",         action="store_true",  help="Deep email scan via holehe (pip install holehe)")

    g3 = p.add_argument_group("advanced recon")
    g3.add_argument("--pivot",          action="store_true")
    g3.add_argument("--pivot-depth",    type=int,default=3,   dest="pivot_depth")
    g3.add_argument("--phash",          action="store_true")
    g3.add_argument("--permutations",   action="store_true",
        help="Also scan about 45 variants of the username (asks first; each is a full scan)")
    g3.add_argument("--ai",             default=None,
        type=lambda s: s.lower(),
        choices=["claude","openrouter","nvidia"],metavar="PROVIDER",
        help="AI false-positive filter: claude | openrouter | nvidia  (case-insensitive)")

    g4 = p.add_argument_group("operational security")
    g4.add_argument("--proxy", default=None, metavar="URL",
        help="Route every probe through a proxy "
             "(http://, https://, socks4://, socks5://; socks needs aiohttp-socks)")
    g4.add_argument("--tor", action="store_true",
        help=f"Shorthand for --proxy {netconfig.TOR_PROXY} (local Tor SOCKS port)")
    g4.add_argument("--location", default=None, metavar="PLACE",
        help="Known subject location (e.g. \"Wellington, New Zealand\"): "
             "candidate profiles stating a conflicting location are flagged before confirmation")

    p.add_argument("--format",    default="json", choices=["json","csv","txt","stix","all"],
                   help="Result files: json, csv, txt, stix (a STIX 2.1 bundle for threat "
                        "intelligence platforms), or all")
    p.add_argument("--report",    action="store_true", help="Generate PDF/HTML investigation report")
    p.add_argument("--email-permute", action="store_true", dest="email_permute",
                   help="Generate likely email permutations from username + check with holehe")
    p.add_argument("--output",    default=None, metavar="DIR",
                   help="Results folder (default results/<name>), inside the current folder")
    p.add_argument("--no-browser",action="store_true", dest="no_browser",
                   help="Don't open the graph in a browser at the end")
    p.add_argument("--record-attempt", action="store_true", dest="record_attempt",
                   help="Write sealed evidence of this scan (witnessed tests, audits): UTC times, "
                        "the exact site database (with its SHA-256), per-site outcomes and a "
                        "fingerprint of the whole file, printed at the end for the video")
    p.add_argument("--plain", action="store_true",
                   help="Plain progress: one line per step and per account, nothing redrawn, no "
                        "colour in the live view. For logs, pipes and screen readers (also used when "
                        "the output is not a terminal)")
    p.add_argument("--quiet", action="store_true",
                   help="No progress while the scan runs; the results and the summary are still shown")
    p.add_argument("--json", action="store_true", dest="json_out",
                   help="For other programs: print one JSON object on standard output when the "
                        "scan is over (the confirmed accounts with platform, url and confidence, "
                        "and the counts) and send everything else to standard error. Never "
                        "opens a browser and never asks a question. Files are still written to "
                        "the results folder")
    p.add_argument("--serve", action="store_true",
                   help="Start a local web page (http://127.0.0.1:8765/) for people who do not use a "
                        "terminal, in English, Hindi, Spanish, Arabic, Portuguese and Russian, with a "
                        "small HTTP API. It listens on this computer only")
    p.add_argument("--port", type=int, default=8765, metavar="N",
                   help="With --serve: the port to listen on (default 8765)")
    p.add_argument("--phone", default=None, metavar="NUMBER",
                   help="A phone number with its country code (+919876543210). Opt-in, never part of "
                        "--all, and it needs --purpose. Shows what the number itself says (country, "
                        "carrier at issue, kind of line; offline, needs pip install helix-osint[phone]), "
                        "whether the accounts found for -u show it, and with --breach whether it is "
                        "in known breaches (HIBP_API_KEY). Nothing is ever sent to the number")
    p.add_argument("--show-number", action="store_true", dest="show_number",
                   help="With --phone: write the number in full in the output. By default its "
                        "middle digits are hidden, and the sealed record never holds it in full")
    p.add_argument("--me", action="store_true",
                   help="Check yourself: scan every source for your own username (-u) and, with "
                        "-e, your address against the breach lists, then show for each account "
                        "where to delete it and write <name>_my_accounts.html. Same as --all "
                        "(and --breach with -e) with the purpose \"my own accounts\"")
    p.add_argument("--left-out-token", default=None, metavar="NAME", dest="left_out_token",
                   help="Print the token for a username or email address, to ask that it is never "
                        "looked up with Helix (see docs/LEFT_OUT.md), and exit. The name itself "
                        "is not sent anywhere")
    p.add_argument("--purpose", default=None, metavar="TEXT",
                   help="Why this scan is run, in your words (\"my own accounts\", \"audit agreed "
                        "with the client on 3 Nov\"). Sealed into the --record-attempt evidence and "
                        "kept in the report and the --watch history; without it they say \"not stated\"")
    p.add_argument("--collector", default=None, metavar="NAME",
                   help="Who runs this scan (a name, a case or badge number). Sealed into the "
                        "--record-attempt evidence when given")
    p.add_argument("--watch", action="store_true",
                   help="Keep a history for this username and say what changed since the last "
                        "--watch scan: new, removed and changed accounts. Each snapshot is "
                        "hashed and chained to the one before (in <name>_watch/). Run it from "
                        "the same folder each time, for example daily from cron")
    p.add_argument("--notify", metavar="URL", dest="notify",
                   help="With --watch: post new, removed and changed accounts to this webhook "
                        "(Discord and Slack webhooks get their own format, any other address a "
                        "JSON object). Nothing is sent when nothing changed")
    p.add_argument("--notify-always", action="store_true", dest="notify_always",
                   help="With --notify: post after every watch scan, even without changes")
    p.add_argument("--verify-watch", metavar="DIR", dest="verify_watch",
                   help="Re-check a --watch history (every snapshot's hash and the chain) and exit")
    p.add_argument("--save-pages", action="store_true", dest="save_pages",
                   help="Keep the exact page received for every reported account: raw bytes, "
                        "headers and UTC time, each SHA-256 hashed, in <name>_pages/ with an "
                        "index.html. Pages are saved as text so they can never run scripts")
    p.add_argument("--dossier", action="store_true", dest="dossier",
                   help="One folder and zip with everything the scan made: the sealed record, "
                        "the pages as received, every report, the graph, the identity tree and an "
                        "index of why each account is tied to the others, with a manifest of "
                        "SHA-256 hashes (turns on --record-attempt, --save-pages, --report and "
                        "--format all)")
    p.add_argument("--verify-dossier", metavar="PATH", dest="verify_dossier",
                   help="Check a --dossier folder or zip against its manifest and sealed record, and exit")
    p.add_argument("--verify-pages", metavar="DIR", dest="verify_pages",
                   help="Re-hash every page in a --save-pages folder against its manifest and exit")
    p.add_argument("--verify-evidence", nargs="+", metavar=("EVIDENCE", "SITES"),
                   dest="verify_evidence",
                   help="Check a --record-attempt evidence file (and its sites file) and exit")
    p.add_argument("--nsfw",      action="store_true", help="Include adult/NSFW sites from WhatsMyName, Sherlock and Maigret, and holehe's adult-site email checks (excluded by default)")
    p.add_argument("--version",   action="version", version=f"Helix v{__version__}")

    args = p.parse_args()
    if args.help_all:
        p.print_help()
        sys.exit(0)
    if args.help or len(sys.argv) == 1:
        print(SHORT_HELP.format(version=__version__, prog=_prog_name()))
        sys.exit(0)
    if args.theme:
        screen.save_setting("theme", args.theme)
    if args.accessible or args.not_accessible:
        screen.save_setting("accessible", args.accessible and not args.not_accessible)
    args.accessible = bool(args.accessible or screen.load_settings().get("accessible")) and not args.not_accessible
    if args.quick and args.include_off:
        print(f"{R}[!] Use either --quick or --include-off, not both{RST}\n"); sys.exit(1)
    usernames, emails = _targets(args)
    if args.input_file:
        from helix_osint import many
        try:
            batch_names = many.read_names(args.input_file)
        except (OSError, ValueError) as e:
            print(f"{R}[!] --input-file: {e}{RST}\n"); sys.exit(1)
        batch_names = list(dict.fromkeys(usernames + emails + batch_names))
    else:
        batch_names = usernames + emails if len(usernames) > 1 or len(emails) > 1 else []
    if args.variants is not None and (args.variants < 1 or len(usernames) != 1):
        print(f"{R}[!] --variants needs one username and a number from 1{RST}\n"); sys.exit(1)
    run_many = list(args.compare or []) or batch_names or (usernames if args.variants else [])
    args.username, args.email = (usernames or [None])[0], (emails or [None])[0]
    args.directories = not args.no_directories
    args.follow_email = not args.email_only
    if args.verify_evidence:
        sys.exit(evidence.main(args.verify_evidence[:2]))
    if args.verify_watch:
        from helix_osint import watch
        sys.exit(watch.main([args.verify_watch]))
    if getattr(args, "notify", None):
        from helix_osint import notify
        try:
            notify.check_url(args.notify)
        except ValueError as e:
            print(f"{R}[!] {e}{RST}\n"); sys.exit(1)
        if not args.watch:
            print(f"{R}[!] --notify works with --watch{RST}\n"); sys.exit(1)
    if getattr(args, "verify_dossier", None):
        from helix_osint import dossier
        sys.exit(dossier.main(args.verify_dossier))
    if getattr(args, "dossier", False):
        args.record_attempt = args.save_pages = args.report = True
        args.format = "all"
    if args.verify_pages:
        problems = capture.verify(args.verify_pages)
        for prob in problems:
            print(f"FAIL: {prob}")
        if not problems:
            print(f"OK: every saved page in {args.verify_pages} matches its manifest")
        sys.exit(1 if problems else 0)
    args.pivot_depth = min(max(getattr(args,"pivot_depth",3),1),4)
    if args.me:
        from helix_osint.mine import PURPOSE as _MY_OWN
        args.all_sources = True
        args.breach = args.breach or bool(args.email) or bool(args.phone)
        args.purpose = args.purpose or _MY_OWN
    if args.target and not run_many and not any(getattr(args, s) for s in sources.SOURCES):
        args.all_sources = True            # a plain name asks everywhere
    if args.all_sources:
        args.wmn = args.sherlock = args.maigret = args.fediverse = True

    if args.tor and args.proxy:
        print(f"{R}[!] Use either --tor or --proxy, not both{RST}\n"); sys.exit(1)
    try:
        netconfig.set_proxy(netconfig.TOR_PROXY if args.tor else args.proxy)
    except ValueError as e:
        print(f"{R}[!] {e}{RST}\n"); sys.exit(1)

    if args.learn:
        sys.exit(asyncio.run(learn_site(args)))
    if getattr(args, "test_site", None):
        sys.exit(asyncio.run(test_sites(args)))
    if args.serve:
        from helix_osint import web
        web.serve(args.port)
        sys.exit(0)
    if args.left_out_token:
        from helix_osint import leftout
        print(leftout.token(args.left_out_token))
        sys.exit(0)

    if run_many:
        try:
            sys.exit(asyncio.run(_many(args, run_many)))
        except KeyboardInterrupt:
            print(f"\n  {Y}[!] Interrupted.{RST}\n")
            sys.stdout.flush()
            os._exit(130)

    if args.json_out:
        args.full = True
        sys.exit(_run_for_a_program(args))
    # A sealed record is filmed as it is made, and --permutations and
    # --providers talk to the user: they keep the step-by-step output.
    if args.record_attempt or args.permutations or args.providers:
        args.full = True

    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        # Pending probes are torn down at exit; don't print one line per task.
        logging.getLogger("asyncio").setLevel(logging.CRITICAL)
        print(f"\n\n  {Y}[!] Interrupted.{RST}\n")
        sys.stdout.flush()
        os._exit(130)

if __name__=="__main__":
    main()
