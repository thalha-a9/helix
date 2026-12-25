<div align="center">

```
  ██╗  ██╗███████╗██╗     ██╗██╗  ██╗
  ██║  ██║██╔════╝██║     ██║╚██╗██╔╝
  ███████║█████╗  ██║     ██║ ╚███╔╝
  ██╔══██║██╔══╝  ██║     ██║ ██╔██╗
  ██║  ██║███████╗███████╗██║██╔╝ ██╗
  ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝╚═╝  ╚═╝
```

### Decode the digital DNA of any identity

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Version](https://img.shields.io/badge/Version-7.1.0-00ff88?style=flat-square)](https://github.com/thalha-a9/helix/releases)
[![License](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](LICENSE)
[![Sites proven today](https://img.shields.io/endpoint?url=https%3A%2F%2Fthalha-a9.github.io%2Fhelix%2Fbadge.json&style=flat-square)](https://thalha-a9.github.io/helix/)
[![Benchmarks](https://img.shields.io/badge/Benchmarks-reproducible%20%7C%200%20false%20positives-00ff88?style=flat-square)](bench/README.md)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat-square)](https://github.com/thalha-a9/helix/pulls)

**Helix** is an open-source username checker for OSINT, an alternative to Sherlock and Maigret. It knows<br>
**24,818 sites** (the Sherlock, WhatsMyName and Maigret databases plus 3,470 fediverse servers, each site once, 22 Dec 2026),<br>
tests every one of them daily and leaves out the ones that keep failing,<br>
and re-checks every hit live before reporting it: a made-up username comes back with **0 accounts**.<br>
Then it says who they probably belong to: which accounts look like one person, why, and which ones say too little to tell.

*"Finding accounts is easy. Proving them is the job."*<br>
**Thalha Ahmed**, creator of Helix | [@thalha-a9](https://github.com/thalha-a9)

[**Quick Start**](#quick-start) | [**Features**](#what-makes-helix-different) | [**Modules**](#intelligence-modules) | [**Graph**](#the-graph) | [**Install**](#installation)

<img src="docs/images/people.png" width="620" alt="A quick scan of the username mozilla in the local web page: 201 accounts found, two of them probably one owner because both link to the same own site, three that may be one because they give the same full name, 23 that say who they are but match nothing else, and 170 with not enough to say">

</div>

---

## Why Helix?

Most username checkers answer one question, *"Does this username exist on Platform X?"*, and leave you to sort the real hits from the false ones.

Helix answers it across about 23,000 sites with every hit verified, then answers the harder one: **"Which of these accounts belong to the same person?"**

It reads the name, bio, picture, place and links of every profile it finds, puts the accounts that agree into one group per person with the reason for each, and says "not enough to say" for the rest instead of guessing. It starts from a username or an email address, and the answer fits one screen.

```bash
pipx install helix-osint
helix-osint johndoe                      # about 23,000 sites, best known first, every hit verified
helix-osint jane@example.com             # an email address, and the accounts of whoever owns it
helix-osint --compare johndoe john_doe   # are they one person?
```

---

## What Makes Helix Different

Helix builds on Sherlock, WhatsMyName and Maigret. With `--all` it scans
their site databases together with 3,470 Mastodon, Misskey, Lemmy and PeerTube
servers: 24,818 sites on 22 Dec 2026, each checked once, with adult sites and
search pages left out (`--nsfw` adds adult sites back), of which the 23,492
that pass the daily site check are asked. On six made-up names that day,
Helix 7.0.0 got a clear answer from about 21,450 of them each time and
reported no account. On the sites all three tools cover it finds 81% of the
real test accounts, against 90% for Sherlock and 85% for Maigret, and is the
only one of the three that never "found" a made-up name there (see
Benchmarks). Earlier totals are not comparable: until 3.6.3 a profile
address that two databases both list was counted twice, and until 4.0.0 most
Maigret forum sites were asked at an address no profile lives at (see the
changelog). What Helix adds is what happens after a site says "found":

| | What Helix does | Why it matters |
|---|---|---|
| **Live verification of every hit** | Each hit is re-fetched, and two usernames that cannot exist are requested from the same site at the same moment. The hit is kept only if it reproduces and both impossible names get the same clear "no such user" | Login walls, catch-all pages and changed markup are caught automatically, on every site, with no per-site tuning |
| **A measured, reproducible false-positive rate** | 0 false positives on made-up names across the whole database, in sealed runs anyone can verify (8,305 sites in Oct 2026, 11,956 with 4.0.0 on 10 Nov 2026, 23,492 with 7.0.0 on six names on 22 Dec 2026) and in every earlier full run, measured against Sherlock, Maigret, Blackbird and Consensus, and every month in public from January 2027, with the harness and run records in [`bench/`](bench/README.md). One reader's run found 1 (Olx.pl, a page that matched any id-shaped name); fixed in 3.6.1. A reviewer showed that a site accepting any short name could fool the made-up names, which were all longer; since 3.6.2 a short name also gets one of its own length, and the benchmark includes such sites | A number anyone can re-run, not a promise |
| **People, not a list** | Accounts are grouped by what the profiles themselves say: links to each other, the same own site, the same picture or picture code, the same full name or bio. Each group says why, and what speaks against it. What a site writes on every page is removed first, by comparing with a second account there | A list of 200 accounts under one name is usually many people. You see who is who, and how sure Helix is |
| **An email address, without telling its owner** | 25 public directories and records (Gravatar, GitHub, ORCID, PGP keys, bug trackers, code review sites, package registries, mailing lists, papers and [others](docs/EMAIL_SOURCES.md)), tested every day, each answer marked "confirmed by the owner" or "anyone can write this". No password reset, sign-up or login form is ever used | A fact the owner confirmed and a claim anyone could type are not the same evidence |
| **Broken sites repair themselves** | The daily check learns a new rule for a site whose rule stopped working, proves it on a real account and on made-up names, and publishes it for every scan | Site lists rot. This one mends most of what breaks |
| **Identity confidence per finding** | HIGH / MEDIUM / LOW from independent evidence: avatar match, declared cross-link, email, real name, location. A username match alone is never above LOW | "The account exists" and "the account is your subject" are reported separately |
| **Perceptual avatar matching** | The identical picture on two accounts links them (`--phash`); platform defaults and site-wide images are ignored | Corroboration that does not depend on the username |
| **Declared-only relationships** | Employers, organisations and family taken only from what the subject's corroborated accounts state, each with its source and quote | Nothing inferred from shared surnames or followers |
| **Approved-subject gate** | Breach and dark-web lookups only send identifiers the analyst supplied or that come from corroborated accounts | Third parties never receive a stranger's data |
| **Proof of every page** | `--save-pages` keeps the exact response behind each reported account, hashed and timestamped, and the evidence file seals the list | An editor or a court can see what the profile said when it was found |
| **One graph file that explains itself** | Each person in a ring of their own, with accounts, cross-links, avatar matches, breaches and relationships in a single HTML file that works offline and contacts nobody when opened; every line and account says why it is there; layouts by person, link, grade, kind and time; saves as PNG, SVG, GEXF and GraphML | Hand it to someone and it opens, and they can check each tie |
| **Agreement and a time line** | For every pair of accounts, the signals that agree and those that disagree ("probably different people"), and when each account was made and first archived | A username shared by two people shows up as two people |

Where other tools are stronger: SpiderFoot has far more data-source modules and a web UI built for long
investigations. Maigret extracts more profile fields per site, searches
recursively on the IDs it finds, and on the sites both cover finds a few more
real accounts (85% against Helix's 81% in our test, with 1 site where it also
"found" a made-up name). Sherlock finds more still there (90%, with 16 such
sites) and is much faster. Maltego has commercial data feeds and a
mature graph workspace. Helix is the one to reach for when a wrong account in
the report is the expensive mistake.

---

## Intelligence Modules

### Always On
- **Local Heuristic Verifier**: Zero-dependency false-positive engine. Scores every result across 8 signals (WAF pages, generic titles, login redirects, homepage redirects). Runs before anything else, every single scan.

### Core Flags
| Flag | What it does |
|---|---|
| `NAME` or `ADDRESS` | `helix-osint johndoe`, `helix-osint jane@example.com`, or both. Without `-u` a scan asks every site, the best known first. With `-e` alone, Helix looks for the owner's username in the public directories and scans that; `--email-only` stops at the address |
| `--quick` | Only the best-known sites (about 860), in about a minute |
| `--full` | Prints every step and every account in the terminal, as Helix 6 did. By default the result is one screen, and a menu opens the rest: a person, every account, the time line, the graph, the report |
| `--compare A B` | Scans both usernames and says whether they look like one person, with what agrees and what disagrees |
| `--variants N` | Scans the N most likely other spellings of the name on the best-known sites, and says which ones look like the same person |
| `--input-file FILE` | Many usernames, one per line (up to 200), with one table for all |
| `--no-directories` | Do not ask the public email directories. They learn which address was looked up, but do not tell its owner. Helix lists them before it asks. What each one is sent: [docs/EMAIL_SOURCES.md](docs/EMAIL_SOURCES.md) |
| `--accessible` | For screen readers: plain sentences, no moving parts, no columns. Remembered until `--not-accessible` |
| `--theme NAME` | Terminal colours: `normal`, `contrast`, `colorblind` or `none`. Remembered |
| `--no-menu` | Do not ask what to show after the result |
| `--wmn` | Loads WhatsMyName database at runtime: **~590 platforms** after unsafe entries are filtered out |
| `--maigret` | Loads the **Maigret** database at runtime, cached 24h. Each entry is scanned at its own address or its engine's (XenForo, Discourse, uCoz, MediaWiki, Gitea and others), with every "not found" text the entry lists |
| `--fediverse` | **3,925 Mastodon, Misskey, Lemmy and PeerTube servers**, each its own website with its own users. Every server on the list passed a live test (an account that exists there was found, two made-up names were not) and had at least one active user a month. Checked through each server's standard user lookup; servers another database already lists are skipped, and 14 adult servers are only checked with `--nsfw` (reviewed by name, so report any we missed). `tools/update_fediverse.py` rebuilds the list |
| `--all` | Full coverage in one flag: builtin + WhatsMyName + Sherlock + Maigret databases + fediverse servers (24,818 sites on 22 Dec 2026, each profile address once, adult sites and search pages excluded; the 1,326 that the daily check found failing are left out, so 23,492 are asked, in about 4 minutes on a fast link; the databases grow), every hit checked by the control probe |
| `--concurrency N` | Probes in flight at once, fixed (max 1,000). Without it a large scan paces itself: it starts at 150 at once and moves between 60 and 250 by how many sites time out. Measured on 23,320 sites from a data centre, December 2026: 193 s and 207 s self-paced, against 398 s at a fixed 60, with more clear answers. Sites that time out get one calm retry either way, and the end of every scan says how many sites answered |
| `--save-pages` | Keeps the exact page received for every reported account: the raw bytes, response headers, the URL it ended on and the UTC time, each hashed with SHA-256, in `<name>_pages/` with a browsable `index.html`. Proof of what a profile showed at that moment, even if it is deleted later. Pages are saved as text so they cannot run scripts. For sites checked through an official API, the saved page is the API's answer. `--verify-pages DIR` re-checks every file |
| `--dossier` | **One case file**: a folder and the same as a zip with everything the scan made: the sealed record and its site list, the pages as received, every report, the graph, the identity tree, and an index page that says for each account why it is tied to the others. A manifest lists every file with its SHA-256; `--verify-dossier PATH` checks the files and the sealed record. Turns on `--record-attempt`, `--save-pages`, `--report` and `--format all` |
| `--record-attempt` | Writes sealed evidence of the scan, for a witnessed test, an audit or a published result: UTC start and finish, the exact site database and its SHA-256, the outcome for every site, and a fingerprint of the whole file, printed at the end so a screen recording can show it. An email scan (`-e`) gets its own record next to the username one. `--verify-evidence FILE [SITES]` checks it |
| `--purpose TEXT` / `--collector NAME` | Why the scan is run and who runs it, sealed into the `--record-attempt` evidence and kept in the report and the watch history. Without `--purpose` they say "not stated". See [docs/EVIDENCE_SPEC.md](docs/EVIDENCE_SPEC.md) for every field and how the record relates to the Berkeley Protocol |
| `--me` | **Check yourself**: scans every source for your own username and, with `-e`, your address against the breach lists, then shows where to delete each account (deletion pages from JustDeleteMe) and writes `<name>_my_accounts.html` plus an erasure request for sites with no delete button |
| `--watch` | **Watch a username over time**: each `--watch` scan adds a snapshot to a hash-chained history and says what is new, removed or changed since the last one. An account is called removed only when its site clearly says "no such user", never when the site did not answer. `--verify-watch DIR` re-checks the chain. With `--notify URL` it posts new, removed and changed accounts to a webhook (Discord and Slack webhooks get their own format, any other address a JSON object); nothing is sent when nothing changed, unless `--notify-always` |
| `--learn URL` | **Learn a new site** from its profile address (`"https://example.com/u/{username}"`): Helix works out the rule, proves it with the control probe and saves the site to your own list as one line. `--known NAME` gives it an account that exists; without it common names are tried. See [docs/LEARN.md](docs/LEARN.md) |
| `--phone NUMBER` | **A phone number**, opt-in only and never part of `--all`. It needs `--purpose`. Shows what the number itself says (country, region, the carrier it was issued to, kind of line; worked out offline, needs `pip install helix-osint[phone]`), whether the accounts found for `-u` show it, and with `--breach` whether it is in known breaches (Have I Been Pwned, needs `HIBP_API_KEY`). Nothing is ever sent to the number: no sign-up, login or reset form is asked, and no messaging app is checked. Reports hide the middle digits unless `--show-number` is given |
| `--plain` / `--quiet` | How the scan shows itself while it runs. By default a terminal gets a live view of each step (asking every site, the retry, the second attempt, the re-check of hits against made-up names) with speed, time left and why sites gave no clear answer so far, and each account appears the moment it passes the re-check, never before. `--plain` writes one line per step and per account instead (for logs, pipes and screen readers; also used when the output is not a terminal). `--quiet` shows nothing until the results. Every scan ends with a short summary: accounts by grade with the reason, no-answer reasons, and time per step |
| `--no-timeline` / `--no-archive` | After a scan Helix builds a **time line** of the accounts found: when each was made, from the sites that publish it (GitHub, Gitea and Codeberg, Hacker News, Chess.com, Lichess, Keybase, Dev.to, Docker Hub, Bluesky, Reddit, Mastodon and Lemmy servers), and when each profile was first archived by the Internet Archive. Only confirmed accounts are looked up, only at their own site and the archive; the person is never contacted. `--no-archive` leaves the archive out (it learns which profiles were looked at), `--no-timeline` leaves the time line out |
| `--test-site FILE` | **Test a site definition** before offering it to everyone: the daily site check for each site in FILE (one site, or several as in `sites.json`). Made-up names must get a clear "no such user" and the known account (`known`, or `--known NAME`) must be found and pass the control probe. Prints each step and, when it passes, the line for `helix_osint/data/sites.json` |
| `--json` | For other programs: prints one JSON object on standard output when the scan is over (schema `helix.cli.v1`: the confirmed accounts with `platform`, `url` and `confidence`, the unconfirmed ones, and the counts including sites that gave no clear answer) and sends everything a person would read to standard error. Never opens a browser, never asks a question. A scan that cannot run still prints an object, with `error` |
| `--serve` | A local web page at `http://127.0.0.1:8765/` for people who do not use a terminal, with a small HTTP API. It listens on this computer only. English, Hindi, Spanish, Arabic, Portuguese and Russian; the five translations have not yet been checked by a native speaker of each |
| `--include-off` | Also scan the sites the [daily site check](docs/SITE_CHECK.md) switched off (dead or broken on 3 checks in a row, or on the first check for a site that never worked). They are left out by default and every scan says how many |
| `--no-recover` | Skip the second attempt for sites that gave no clear answer (another rule for the same site, or the same request after a pause). Faster, but fewer sites answer |
| `--as-browser` | **Browser mode**, off by default (needs `pip install "helix-osint[browser]"`). The few sites that read the TLS fingerprint (Instagram, Facebook, X, TikTok and others) are asked with Chrome's fingerprint and User-Agent, and a site that answered with a bot check gets one more try that way. Every other site still sees Helix's own name. The sealed record says when it was on |
| `--left-out-token NAME` | Prints the token to send when you ask that a username or address is never looked up with Helix. See [docs/LEFT_OUT.md](docs/LEFT_OUT.md) |
| `--maigret-engine` | Runs the installed **Maigret engine** (`pip install maigret`) as a lead source: every hit is re-fetched and verified by Helix before it is reported. `--maigret-top N` sets how many sites it checks (default 500) |
| `--sherlock` | Loads Sherlock's database at runtime: **~440 platforms**, cached 24h locally |
| `--pivot` | **Identity tree**: follows handles the account holder declares (Keybase proofs, profile links) and scans them, up to 4 hops deep, every hit verified by the control probe and graded like the first scan. Email addresses written in the bios are checked on Gravatar only, which sends nothing to the address. Prints the tree (who declared each handle, one declaration is a lead, two from different profiles is stronger) and saves it as `<name>_tree.json`. Left-out names and addresses are never followed |
| `--phash` | **Perceptual avatar hash**: matches the *same picture* used on two accounts (a different photo of the same person will not match). Platform defaults, site-wide share cards and blank images are ignored |
| `--wayback` | **Wayback Machine**: when each found profile was first and last archived, in how many months, and the bio of the earliest capture (emails / @handles in it listed as leads; a username can change hands) |
| `--crt` | **Certificate Transparency**: domains on certificates that list the subject's email, plus domains named exactly after the username (leads only; anyone can register a name). crt.sh outages are reported as not checked |
| `--paste` | **Paste Intelligence**: public Gists of github.com/&lt;username&gt;. Pastebin text search has had no free source since psbdmp.ws shut down (2026); Pastebin *accounts* are covered by `--sherlock`, `--maigret` and `--all`. Unreachable sources are reported as not checked |
| `--breach` | **Breach sweep**: every confirmed email against XposedOrNot and LeakCheck (powered by [LeakCheck](https://leakcheck.io), which is sent a SHA-256 hash of the address, never the address), plus Have I Been Pwned when `HIBP_API_KEY` is set. It runs after the accounts are found and graded and never changes them. Per-email verdict: which breaches, what was exposed, date range, which sources were checked and when (e.g. *"x@y appears in 7 breaches (2012 to 2024), passwords exposed in 5"*). A source that could not be reached is reported as not checked, never as clean. Metadata only, no credentials |
| `--darkweb` / `--robin` | **Robin dark-web leads**: Ahmia .onion search for the username, confirmed emails and (when corroborated) real name; only hits that contain the exact term are kept. Includes the breach sweep. With `--ai`, the results go to the model as numbered sources and only statements that cite them are kept |
| `--holehe` | **Deep email scan**: which of ~120 sites the address is registered on (holehe). Modules that would send the target a password-recovery email are skipped. Rate-limited sites are reported as not checked, never as "not registered". With `--email-permute`, accounts found for *guessed* addresses are listed as leads and never count as email confirmation |
| `--ai` | **AI false-positive filter**: second verification pass via Claude, OpenRouter (free), or NVIDIA NIM (free) |
| `--providers` | Lists which `--ai` providers are set up (their API keys found) and exits |
| `--controls N` | How many made-up names every hit is checked against (default 3, at least 3). A short username always gets one of its own length. Raise it when a result must be defended; each extra name is one more request per hit |
| `--permutations` | Generates about 45 variants of the username (`john_doe`, `johndoe1`, `realjohndoe`, `johndoe.dev` and so on), asks before scanning, then checks each one on every selected site, control probe included. With `--all` that is about 45 full scans, so use it with the built-in sites or one database |
| `--nsfw` | Includes adult sites, which are left out by default everywhere: the adult entries of WhatsMyName, Sherlock and Maigret, 14 adult fediverse servers, and holehe's adult-site email checks |
| `--wmn-timeout` / `--sherlock-timeout` / `--maigret-timeout` | Seconds to wait while downloading each site database (default 30). Raise them on a slow link: a download that fails or times out leaves that database out of the scan. Sherlock and Maigret are cached for 24 hours, so a second scan the same day does not download them again |
| `--output DIR` | Where results are written (default `results/<name>`). Must be inside the current folder |
| `--no-browser` | Don't open the interactive graph in a browser when the scan ends |

### Auto-Triggered
- **Relationship map**: built from what the subject's own accounts *declare*: employers and former employers ("engineer at Globex", "ex-Initech", GitHub company field), organisations (public GitHub orgs, "maintainer of ..."), family members named by handle ("my wife @...") and accounts the bio mentions. Never inferred from shared surnames, followers or co-occurrence. Only accounts corroborated as the subject's (identity MEDIUM/HIGH) are read: a bio on an account that merely shares the handle may be a stranger's, so those declarations are counted but not mapped. Each edge carries its source, quote and a confidence that can never exceed the declaring account's; two independent accounts are needed for HIGH. Shown in the console, graph, report, JSON, CSV and TXT
- **Between the accounts**: for every pair of found accounts, which signals agree (same picture, one links to the other, same name, same country) and which disagree (different names, different countries, clearly different pictures), with a plain verdict: tied, probably different people, or mixed. Pairs with no signal either way are left out, because the same username on two sites is often two people. No requests: it reads what the scan already has. Shown in the console, the graph (click a line) and the JSON
- **Time line**: see `--no-timeline` above
- **Approved-subject gate**: breach and dark-web lookups send identifiers to third parties, so only analyst-supplied identifiers (`-u`, `-e`) and those from accounts corroborated as the subject's (identity MEDIUM/HIGH) are queried. Anything held back is listed with the reason
- **GitHub Deep Recon**: runs automatically when a GitHub profile is found, and is labelled with that account's identity grade: until it is corroborated, the facts may describe someone else who has the same handle. Extracts real emails from public commits (filters noreply), org memberships, language stats, npm packages, and infers timezone from commit timestamp distribution (requires >=15 commits for confidence)

---

## The Graph

`<name>_graph.html` is one file with everything inside it, the drawing library included (D3 7.8.5, shipped with Helix and checked against its published SHA-512). It works offline, and opening it contacts nobody.

- **Five layouts:** *People* (each probable person in a ring, those tied to nothing beside them, and the accounts that say too little below), *Links* (how the accounts connect), *By grade* (HIGH in the middle, then MEDIUM, then LOW), *By kind* (social, developer, gaming...), and *Time line* (each account placed by when it was made or first archived; undated ones beside it).
- **Every line explains itself:** click a line to see why two accounts are tied (one links to the other, same picture, same name, same country) or why they look like two people (different names, different countries, drawn dashed in red).
- **Every account explains itself:** click it for its grade and the reason, when it was made and first archived, the page title, and a button that opens the profile (http and https addresses only).
- **Works on a phone:** the graph takes the screen, and what you touch opens below it.
- **Large results stay quick:** drawn on a canvas; 800 accounts redraw about 60 times a second.
- **List view** (L): the same data as a table, for keyboards and screen readers. Find (/), fit (F), light and dark themes.
- **Save as** PNG, SVG, GEXF and GraphML (for Gephi, i2, Maltego and Tracebound) or JSON.

---

## Quick Start

```bash
pipx install helix-osint          # or: pip install helix-osint
helix-osint johndoe
```

Or try it without installing anything (needs [uv](https://docs.astral.sh/uv/)):

```bash
uvx helix-osint johndoe
```

From source:

```bash
git clone https://github.com/thalha-a9/helix.git
cd helix
pip install -r requirements.txt
python helix.py -u johndoe
```

The command is installed as both `helix-osint` and `helix`. Use `helix-osint`
where the Helix text editor is also installed (it owns `helix` on Arch Linux).

---

## Installation

**Required**
```bash
pip install aiohttp
```

**Optional extras**
```bash
pip install "helix-osint[browser]"  # browser mode for the fingerprint sites (--as-browser)
pip install imagehash Pillow # Perceptual avatar hash matching (--phash)
pip install holehe            # Deep email scanning 120+ platforms (--holehe)
                              #   Kali/Debian: if the build fails with "install_layout",
                              #   use: pip install --use-pep517 holehe
pip install "httpx[socks]"    # holehe over --tor / SOCKS proxies
pip install weasyprint        # PDF output for --report
pip install "helix-osint[ai]"   # AI verification (--ai): needs a Rust toolchain where no wheel exists
```

**Or install everything at once**
```bash
pip install "helix-osint[full]"       # every module except --ai
pip install "helix-osint[full,ai]"    # and --ai
```

On Termux (Android), install without the extras that need a compiler: `pip install "helix-osint[socks,phone]"`.

**Or run it with Docker** (every module included, nothing to install; Linux, macOS and Windows, Intel and ARM)
```bash
docker run --rm -v "$PWD:/data" ghcr.io/thalha-a9/helix -u johndoe
```
Reports land in `./results`. Add `--user "$(id -u):$(id -g)"` if the files should belong to your
user. Tor running on your machine: on Linux add `--network host` and use `--tor`; on macOS and
Windows use `--proxy socks5h://host.docker.internal:9050`.

**Set GITHUB_TOKEN for 5000 req/hr on GitHub API** (optional, default is 60/hr):
```bash
export GITHUB_TOKEN=ghp_yourtoken
```

---

## Usage

```bash
# Every site, best known first, and who the accounts probably belong to
python helix.py johndoe

# An email address, or both
python helix.py jane@example.com
python helix.py johndoe johndoe@gmail.com

# Under a minute: only the best-known sites
python helix.py johndoe --quick

# Are these two one person? Which other spellings do they use?
python helix.py --compare johndoe john_doe
python helix.py johndoe --variants 5

# The 56 built-in sites, with the graph opened at the end
python helix.py -u johndoe

# Full power: all intelligence modules
python helix.py -u johndoe --wayback --crt --paste --pivot --phash

# Username + email: two root nodes, cross-matched in graph
python helix.py -u johndoe -e johndoe@gmail.com --breach --holehe

# Dark-web leads + breach sweep, analysed by an LLM with cited sources only
export HIBP_API_KEY=...        # optional: adds Have I Been Pwned to the breach sweep
python helix.py -u johndoe -e johndoe@gmail.com --darkweb --ai claude

# Bigger scan: ~1,080 platforms
python helix.py -u johndoe --wmn --sherlock

# AI-verified scan (free, no API key cost)
python helix.py -u johndoe --ai openrouter

# Recursive pivot: auto-scan aliases up to 4 hops deep
python helix.py -u johndoe --pivot --pivot-depth 4

# Permutations: scan johndoe1, john.doe, realjohndoe, etc.
python helix.py -u johndoe --permutations

# Full database (about 23,000 sites), with sealed evidence of the run
python helix.py -u johndoe --all --record-attempt --no-browser
python helix.py --verify-evidence results/johndoe/johndoe_evidence.json results/johndoe/johndoe_sites.json

# Everything, saved to custom dir, no browser
python helix.py -u johndoe -e johndoe@gmail.com \
  --wmn --sherlock --wayback --crt --paste \
  --pivot --phash --breach --holehe \
  --ai openrouter --format all --no-browser --output ~/Desktop/report

# Check yourself: your accounts, your leaks, and where to delete each one
python helix.py --me -u yourname -e you@example.com

# Watch a username: run it again later to see what changed
python helix.py -u johndoe --all --watch

# Teach Helix a new site
python helix.py --learn "https://example.com/u/{username}"

# Check which AI providers are configured
python helix.py --providers
```

---

## Operational Security

**How Helix identifies itself.** Every request names Helix, its version and
its homepage in the User-Agent (`Helix-OSINT/7.1.0 (+https://github.com/thalha-a9/helix)`).
It does not rotate browser User-Agents: measured on 783 sites, its own name
got as many clear answers. A few sites (Instagram, Facebook) answer a request
that does not look like Chrome with a login wall that reads like "no such
user", so by default Helix sends them nothing and counts them as no clear
answer. `--as-browser` asks those sites, and only those, as Chrome; use it
knowing that it means posing as a browser to them.

> **By default every probe leaves from your real IP.** A scan opens dozens of
> near-simultaneous connections to the same username across many platforms:
> a distinctive, easily-logged pattern. A subject who monitors their own
> profile access logs, or who runs a honeypot account on a self-hosted
> instance, can see and attribute the reconnaissance directly to you.
> Route your traffic before scanning anyone real.

```bash
# Route every probe over a local Tor SOCKS port
python helix.py -u johndoe --tor

# Any HTTP/HTTPS/SOCKS4/SOCKS5 proxy
python helix.py -u johndoe --proxy socks5://127.0.0.1:1080
python helix.py -u johndoe --proxy http://user:pass@10.0.0.5:3128

# HTTP_PROXY / HTTPS_PROXY environment variables are honoured as a fallback
HTTPS_PROXY=http://10.0.0.5:3128 python helix.py -u johndoe
```

SOCKS proxies need `aiohttp-socks`:

```bash
pip install aiohttp-socks
```

The proxy covers the whole engine: the username checker, the email checker,
avatar hashing, every intelligence module, and the Sherlock / WhatsMyName /
Maigret / holehe adapters. Helix prints its egress on every run, and warns
when traffic is going out direct. Proxy credentials are redacted from all
output and never written to a report.

### Known subject location

When you already know where the subject is, pass it. Candidate profiles that
*state* a conflicting location are flagged loudly before you confirm them:
the single most common source of mistaken-identity findings.

```bash
python helix.py -u johndoe --location "Wellington, New Zealand"
```

Location is optional and never required. A profile with no stated location is
never penalised, and a conflicting profile is flagged rather than discarded:
the judgement stays yours.

---

## AI Verification

Helix has a two-layer false-positive filter:

**Layer 1: Local heuristic verifier** (always on, zero cost)
Scores every result across 8 signals. A single generic title (e.g. `"Pinterest"` instead of a username) instantly purges the result. WAF/Cloudflare pages scored separately at 80 points. Threshold: 60 for normal results, 85 for OG-validated high-confidence results.

**Layer 2: AI verifier** (`--ai`, optional)
Sends uncertain results to an LLM with a strict system prompt. Three providers:

| Provider | Flag | Cost | Setup |
|---|---|---|---|
| Claude Sonnet 5.5 | `--ai claude` | Paid | `export ANTHROPIC_API_KEY=...` |
| Nemotron 3.5 Super on OpenRouter | `--ai openrouter` | **Free tier** | `export OPENROUTER_API_KEY=...`, key from [openrouter.ai](https://openrouter.ai) |
| Nemotron 3.5 Super on NVIDIA NIM | `--ai nvidia` | **Free tier** | `export NVIDIA_API_KEY=...`, key from [build.nvidia.com](https://build.nvidia.com) |

Every result the AI sees has already passed the control probe, so it may only
remove pages whose title is a login wall, an error or a bot check; it never
overrules the probe on a generic title. If a model is busy, retired or gives
no usable answer, Helix tries the provider's next model, and
`export HELIX_AI_MODEL=<model id>` picks one yourself.

---

## Architecture

```
helix/
|-- helix.py                         # Starts the CLI from a source checkout (not installed)
|-- pyproject.toml                   # pip installable (helix-osint)
|-- helix_osint/                     # The one package that is installed
|   |-- cli.py                       # CLI entry point + orchestrator (helix-osint, python -m helix_osint)
|   |-- api.py                       # The scan as a library: helix_osint.api.scan
|   |-- checker.py                   # Async engine (aiohttp), self-pacing, hits re-checked during the sweep
|   |-- live.py                      # What a running scan shows in the terminal, and the closing summary
|   |-- platforms.py                 # 56 platform definitions with OG/API detection
|   |-- verifier.py                  # Local heuristic false-positive engine
|   |-- graph.py                     # The graph page (data/graph.html, D3 bundled in data/)
|   |-- timeline.py                  # Time line: creation dates and first archive captures
|   |-- profile.py                   # Reads name, bio, picture, place and links from a profile page
|   |-- people.py                    # Which accounts look like one person, and why
|   |-- email_intel.py               # Public email directories, and what the address itself says
|   |-- email_sources.py             # The email sources beyond the first nine, one function each
|   |-- rarity.py                    # How common a username is
|   |-- many.py                      # Compare two names, variants, name lists
|   |-- screen.py                    # The one-screen result, the menu, themes, screen reader mode
|   |-- agreement.py                 # What agrees and disagrees between accounts
|   |-- report.py                    # JSON / CSV / TXT exporters
|   |-- permutations.py              # Username variation generator
|   |-- pivot.py                     # Concurrent BFS alias pivot engine
|   |-- tree.py                      # Identity tree: who declared which handle and address
|   |-- phash.py                     # Perceptual avatar hash matcher
|   |-- relationships.py             # Declared-only relationship map
|   |-- subject.py                   # Approved-subject identifier gate
|   `-- modules/
|       |-- wayback.py               # Archive.org CDX API + archived HTML parser
|       |-- github_deep.py           # GitHub API deep recon + timezone inference
|       |-- crt.py                   # Certificate transparency (crt.sh)
|       |-- paste.py                 # GitHub Gist intelligence
|       `-- robin.py                 # Dark-web leads (Ahmia) + cited AI analysis
|   `-- adapters/
|       |-- sherlock_adapter.py      # Sherlock data.json loader (24h cached)
|       |-- wmn_adapter.py           # WhatsMyName loader
|       |-- holehe_adapter.py        # holehe email scanner wrapper
|       |-- breachdb.py              # Breach sweep (XposedOrNot, Have I Been Pwned)
|       `-- ai_verifier.py           # Multi-provider async AI verification
|-- bench/                           # Reproducible benchmarks: mock web, precision/recall, records
`-- results/                         # Output (git-ignored)
    `-- username/
        |-- username_graph.html      # The graph, one file that works offline
        |-- username_TIMESTAMP.json  # Full structured report
        |-- username_TIMESTAMP.csv
        `-- username_TIMESTAMP.txt
```

---

## How False Positive Prevention Works

**Every hit must survive a live cross-check before it is reported.** At the moment of checking, Helix re-requests the profile and two usernames that cannot exist. A hit is kept only if the profile is found again (twice) and both made-up names get the same clear "no such user" answer. A site that "finds" a made-up name is a catch-all, and is dropped. A made-up name that only gets a rate limit, challenge or gateway error proves nothing, so that hit is dropped as unverifiable. Pages judged by status code or by the absence of a not-found message must also name the exact user, so a rate-limit page, a sign-in redirect or a search result listing `jackie` cannot pass for `jack`.

Measured live (Oct 2026) on the `--all` database as it was then (6,158 sites; 8,305 in 3.5.0, see the rehearsals under Benchmarks), default settings:

- **0 false positives** in each of 12 scans of fresh made-up usernames since these checks were added (the last 5 on the current code; 8 per scan before them).
- **Precision on real names:** every sampled hit was a real account when checked against the live page (40 of 40, `--all`, username `jack`; every built-in hit for `jack`, `torvalds`, `max`, `Gargron`).
- **Cross-links:** all cross-links found on 16 real usernames were genuine: Keybase cryptographic proofs and profile links set by the account holder.
- **Avatar matches:** all 5 matches on the same 16 usernames were the identical personal photo, checked by eye; no defaults or look-alikes.
- **Email:** made-up addresses (`@example.com`) get 0 accounts from Gravatar and from holehe's 118 sites.

What "no false positive" means here: a reported account exists. Whether it belongs to *your* subject is a separate question, and that is what the identity grade below answers, and a username match alone is only ever LOW.


Helix uses the right detection method per platform instead of naive HTTP 200 checks:

| Platform | Method | Why |
|---|---|---|
| Reddit | `reddit.com/user/{u}/about.json`, the `"is_employee"` field | JSON API; field only exists for valid users |
| Bluesky | AT Protocol API | SPA: static HTML is useless |
| Chess.com | `api.chess.com/pub/player/{u}` | Official public API |
| Lichess | `lichess.org/api/user/{u}` | Official public API |
| GitHub | `og:title` parsed + validated against known error strings | Server-side rendered, reliable |
| Medium | `og:title` rejects homepage redirect string | Catches "Where good ideas find you" |
| Twitter/X | not-found text + the page must name the user | Often a login wall: then counted as no clear answer |
| Instagram | profile `og:title` "Name (@user)" | Logged out, anything else is a wall |
| TikTok | embedded user record `"uniqueId":"user"` | Unknown names get statusCode 10221 |
| Keybase | public lookup API | Pages lost og:title; the API also gives cryptographic proofs |
| Facebook, Threads | never reported | Logged out they show the same wall for every name |

---

## Control Probe

Measured live on 29 Oct 2026, the full database at the time (8,381 sites), a username
nobody has: **72 accounts "found" with the control probe off, 0 with it on.**

<img src="docs/images/scan.svg" width="820" alt="Helix 4.0.0 scanning a made-up username across all 11,956 sites: catch-all sites dropped by the control probe, 0 accounts reported, sealed with a fingerprint">

Big username databases are full of sites that answer "found" for **any** name:
login walls (Facebook and Instagram when logged out), catch-all pages, sites
whose markup changed since the database entry was written. A single site like
that puts a fake account in every report.

So every hit is re-checked, at the same moment, against made-up usernames that
cannot exist: at least three (`--controls N` for more), two shaped like the
name and, for a short name, one of exactly its length, because some sites
accept any short name and refuse longer ones. The hit survives only if it is
found again (twice) and every made-up name gets a clear "no such user" answer.
When only the one of the same length is "found", the hit is reported as
unconfirmed, with the reason, instead of as an account. A site that "finds" a
random name is a catch-all; a random name that only gets a rate limit,
challenge or gateway error proves nothing, so that hit is dropped as
unverifiable. No per-site tuning: it holds across the whole database. Sites seen
answering unknown names at random are blocked outright.

Leads from the Maigret engine get the same treatment by URL: the page must name
the user, the made-up names must all get the same clear answer, and a lead
whose URL cannot be rebuilt for another name is not kept. `--no-control` turns
the probe off (faster, **not** covered by the no-false-positive measurements).

Database entries are also validated before they are scanned: a URL that is not
a real web address, an unfilled template, or a detection rule with no evidence
(which would match every page) is skipped and counted.

---

## Who Is It?

A username is not a person. After a scan, Helix reads what each profile says
about its owner and compares every pair of accounts:

| What agrees | How strong |
|---|---|
| the address you gave, shown on both or confirmed by both | proof enough on its own |
| the same picture code (Gravatar and others publish a code made from the owner's address) | proof enough on its own |
| the profiles link to each other | proof enough on its own |
| one links to the other, or both link to the same own site | enough on its own |
| the same picture | enough on its own |
| the same full name, the same bio | needs one more |
| the same place, an uncommon username | supports, never enough |

Different full names or different countries count against, and keep two
groups apart unless something in the first three rows ties them. Each group is
called "probably one person" or "may be one person", with the reasons beside
every account. Accounts that say nothing about their owner are listed as "not
enough to say". Most accounts under a well-known name end up there, because
most of them belong to strangers.

A profile can be copied, and a fan can use a famous name. A group is a lead
with its reasons, not a proof of identity.

What the site itself writes on every page (its own name, picture and links) is
not evidence. Helix asks for a second real account on the same site and drops
what both pages have in common.

---

## Identity Confidence

Finding an account proves the account exists. It does not prove it belongs to
your subject. Every finding gets a separate identity grade built only from
independent evidence that agrees:

| Selector | Evidence |
|---|---|
| username | same username: every finding has this, so on its own it is weak |
| avatar | perceptual-hash match with another found profile (`--phash`) |
| cross_link | the profile's bio links to another found profile, or vice versa |
| email | the same platform was also confirmed from the subject's email (`-e ... --holehe`) |
| real_name | the page names the real name extracted from a *different* profile |
| person | the account is in a group with another one (see [Who Is It?](#who-is-it)) |
| location | the stated location agrees with `--location` |

- **LOW**: username only. Treat as a lead, not a finding.
- **MEDIUM**: two selectors.
- **HIGH**: three selectors, or two where one is avatar, cross-link or email.

A single selector is never HIGH, status-code-only detection caps at MEDIUM, and
a location conflict caps at LOW. The supporting evidence is listed next to
every grade in the console and in all reports.

---

## Output Formats

| Format | Contents |
|---|---|
| `_graph.html` | The graph: one file, works offline, five layouts, saves as PNG, SVG, GEXF, GraphML and JSON |
| `_report.html` / `.pdf` | Investigation report (`--report`; PDF needs weasyprint) |
| `.json` | Full structured report including intel bundle (wayback, GitHub deep, CRT, paste) |
| `.csv` | Spreadsheet-friendly, all platforms |
| `.txt` | Clean terminal-style summary |
| `_stix.json` | STIX 2.1 bundle (`--format stix`) for OpenCTI, MISP and other threat intelligence platforms: a `user-account` and a `url` per confirmed account with Helix's grade, and an `observed-data` object that counts the sites with no clear answer |
| `_dossier.zip` | Everything above in one case file with a SHA-256 manifest (`--dossier`) |

---

## Benchmarks

**Against other username tools.** Two questions, measured on one cloud server with each tool in its documented full mode.

*Fake accounts:* six made-up usernames that cannot exist, so every account reported is false (5 to 6 December 2026; Helix 7.0.0 run again on the same names on 22 December).

| Tool | Sites asked per name | False accounts, 6 names | Time per name |
|---|---|---|---|
| **Helix 7.0.0** | 23,492 | **0** | 244 s |
| Maigret 0.6.7 | 15,661 | 200 | 231 s |
| Sherlock 0.16.2 | 481 | 44 | 16 s |
| Consensus 0.4.13 | 9,390 checks | 43 | 970 s |
| Blackbird (git main) | 691 | 1 | 39 s |

*Real accounts:* on the 383 sites all three databases cover, each tool asked for the test account Sherlock's database publishes there, and for a made-up name of the same length. A find counts only where the tool did not also "find" the made-up name (22 December 2026).

| Tool | Real test accounts found | Sites where it also "found" a made-up name |
|---|---|---|
| **Helix 7.0.0** | 206 of 254 (81%) | **0** |
| Sherlock 0.16.2 | 228 of 254 (90%) | 16 |
| Maigret 0.6.7 | 217 of 254 (85%) | 1 |

Helix finds fewer real accounts than Sherlock and Maigret on the sites they share, asks many more sites, and is the only one that reported nothing for a made-up name. The largest group of its misses is bot checks, refusals and sites with no clear answer for a made-up name; the rest are accounts it found on a second try, rules that need work, and sites the daily check has switched off. Measured with 5.0.0, the re-check costs about 30 seconds a name; without it Helix asks about 68 sites a second, level with Maigret, and reports 6 to 9 false accounts a name. Method, caveats and every tool's raw output: [`bench/results/`](bench/results/) (`2026-12-05_false_positives`, `2026-12-22_false_positives_7.0.0`, `2026-12-22_real_accounts`). From January 2027 both runs repeat every month in public on the `benchmark` branch.

*Accounts in the wrong group:* the accounts found under the names of 10 organisations (1,984 accounts on the 860 or so best-known sites, 22 December 2026). Two accounts found under two different names have different owners, so a tie between them is a mistake. Helix tied **0 of 1,763,516** such pairs. The first run found 39 mistakes with one cause, which was fixed before 7.0.0; the same ten names were used again. It does not measure how many accounts of one owner Helix leaves apart. Every group, method and caveats: [`bench/results/2026-12-22_grouping/`](bench/results/2026-12-22_grouping/README.md).

Every number Helix publishes comes from `bench/` and can be re-run by anyone:

```bash
python -m bench.benchmark --sites 6000 --concurrency 300 --repeat 3 --json bench/results/my_run.json
```

The harness serves 6,000 fake platforms from a separate process, 2 % of them
catch-alls that answer "found" for any name, and scores the full pipeline
(scan, control probe, then verifier) against exact ground truth.

| 29 Oct 2026, 6,000 sites, control probe on | sites/s | precision | recall | false positives |
|---|---|---|---|---|
| default concurrency (60) | 260.9 | 1.000 | 1.000 | 0 |
| `--concurrency 300` | 387.0 | 1.000 | 1.000 | 0 |

**Live, sealed record rehearsal** (29 Oct 2026, final 3.5.0 code, `--all --record-attempt --save-pages --concurrency 250`):

| username | sites | clear answers | accounts reported | wall |
|---|---|---|---|---|
| made up at random just before the run | 8,305 | 6,918 | **0** | 167.1 s |
| `jack` (789 pages saved and hashed) | 8,305 | 6,791 | 789 | 265.8 s |

The made-up-name evidence is published in `bench/results/` and verifies with
`helix-osint --verify-evidence`.

That run was on a fast data-centre link. The same check on a laptop over a
mobile hotspot (30 Oct 2026, Kali, 4 threads), 8,305 sites each time:

| `--concurrency` | clear answers | accounts reported (made-up name) | wall |
|---|---|---|---|
| 100 | 6,971 | **0** | 516.7 s |
| **150** | **7,032** | **0** | **419.6 s** |
| 250 | 7,022 | **0** | 445.8 s |

So expect a few minutes for `--all` on a fast connection and 7 to 9 minutes on
a slow one. The best `--concurrency` depends on the link: 250 was fastest on
the data-centre link, but on the hotspot it overloaded the connection (about
2,350 probes timed out on the first pass, against 580 at 150) and the re-check
pass made it slower. Start at 150 and compare the clear-answer count.

Metric definitions, the record files and the live method are in [`bench/README.md`](bench/README.md).

---

## Contributing

Pull requests and issues are welcome, and Helix is actively maintained.
See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, how to add or fix a site, and
what a pull request needs. Found an account Helix reported that doesn't exist?
Use the **False positive** issue form: it's the most useful report you can send.
Security problems go through [SECURITY.md](SECURITY.md), privately.

---

## Use it from other tools

- **Python:** `from helix_osint.api import scan_sync; report = scan_sync("johndoe", sources="all")` runs the same scan as the command line and returns one dictionary. `scan_email()` does the same for an address. `is_left_out()` checks a name or address against the left-out list before you store it, and `record_attempt()` with `verify_evidence()` seals a report and checks it later. The names in `helix_osint.api.__all__` stay stable within a major version.
- **MCP server:** `pip install "helix-osint[mcp]"`, then add `{"mcpServers": {"helix": {"command": "helix-mcp"}}}` to any client that speaks the Model Context Protocol. Four tools: `scan_username`, `scan_email`, `compare_usernames` and `helix_status`. Every scan needs a stated purpose. Answers hold only confirmed accounts, the unconfirmed ones apart, and how many sites gave no clear answer and why, so "no answer" is never read as "no account". Browser mode is not offered through it.
- **Maltego and SpiderFoot:** a local transform and a module in [`integrations/`](integrations/README.md). Both are tested against the formats the two tools document. Neither has yet been run inside Maltego or SpiderFoot itself.

---

## Site status

Every site Helix can scan is checked once a day: a made-up name must get "no
such user", and where a known account exists it must be found. Sites that are
dead or broken three checks in a row are switched off until they work again
(one failed check for a site that has never worked), and every scan says how
many were left out. Where a site is listed in several databases and the rule
Helix kept cannot prove itself, the check tries the other databases' rules and
scans use the one that works. Where no rule works any more, the check learns a
new one from an account that exists and from made-up names, and scans use it
once it is proved. How it works, and how to run the
check yourself: [docs/SITE_CHECK.md](docs/SITE_CHECK.md).

---

## Legal & Ethics

Helix is built for **security research, bug bounty reconnaissance, OSINT education,
and for people checking their own accounts**. The pages it reads are public; that does
not make every use of it fair or lawful. Have a reason you can defend before you look
up someone else, and state it with `--purpose`.

- [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md): what Helix is and is not for, and what the GDPR and India's DPDP Act ask of you, in plain words.
- [docs/EMAIL_SOURCES.md](docs/EMAIL_SOURCES.md): every email source, what it is sent and who can write there.
- [docs/LEFT_OUT.md](docs/LEFT_OUT.md): how anyone can ask that their username or address is never looked up.
- `helix --me`: find your own accounts and delete the ones you no longer want.

The author is not responsible for misuse.

---

## Written about

- [The OSINT Newsletter](https://www.linkedin.com/posts/helix-is-an-open-source-python-tool-that-ugcPost-7528402765367201795-9A3k/), December 2026

## Related Projects

- [esp32-iot-audit](https://github.com/thalha-a9/esp32-iot-audit): ESP32 IoT security scanner
- [esp-pentest-toolkit](https://github.com/thalha-a9/esp-pentest-toolkit): Wireless ESP32/8266 pentest toolkit

---

<div align="center">

Built by **Thalha Ahmed** | [@thalha-a9](https://github.com/thalha-a9)

*If Helix helped you: drop a star and share it with your security community.*

</div>
