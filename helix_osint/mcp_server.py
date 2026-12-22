"""
Helix as an MCP server (Model Context Protocol), for programs that call tools
over MCP.

    pip install "helix-osint[mcp]"
    helix-mcp                           (stdio, the usual way a client starts it)

Client configuration:

    {"mcpServers": {"helix": {"command": "helix-mcp"}}}

The tools run the same scan as the command line: the control probe on every
hit, the identity grades, the switched-off sites left out and the left-out
list honoured. They return only confirmed accounts, the unconfirmed ones
apart, and the count of sites that gave no clear answer with the reasons, so
a caller never mistakes "no answer" for "no account". Every scan needs a
stated purpose, which is returned with the result. Browser mode is not
offered here: Helix names itself in every request.
"""

import asyncio
import sys
from typing import Any, Dict, List, Optional

from helix_osint import __version__, api, people

INSTRUCTIONS = (
    "Helix checks where a username or an email address has an account, and "
    "re-checks every hit live against made-up names before reporting it. "
    "Give a purpose with every scan. Results list confirmed accounts; "
    "'unanswered' counts sites that gave no clear answer, which is not the "
    "same as no account. 'identity_confidence' says how strongly an account "
    "is tied to the others found: LOW means the same username only. A "
    "username or address whose owner asked to be left out is refused."
)

MIN_PURPOSE = 5
SOURCES = ("builtin", "all", "wmn", "sherlock", "maigret", "fediverse")


def _account(r: Dict) -> Dict:
    out = {"platform": r.get("platform"), "url": r.get("url"),
           "category": r.get("category") or "", "source": r.get("source") or "",
           "identity_confidence": r.get("identity_confidence") or "LOW",
           "evidence": list(r.get("evidence") or [])}
    for key in ("og_title", "declared_bio", "bio_links", "location_hints", "profile", "account_made"):
        if r.get(key):
            out[key] = r[key]
    return out


def brief(report: Dict, max_accounts: int = 500) -> Dict:
    """The part of a Helix report a caller needs, small enough to read whole."""
    target_type = report.get("target_type", "username")
    accounts = [_account(r) for r in report.get("accounts", [])]
    s = report.get("summary", {})
    return {
        "tool": f"Helix {__version__}",
        "target_type": target_type,
        target_type: report.get(target_type),
        "purpose": report.get("purpose"),
        "summary": {k: s.get(k) for k in ("attempted", "answered", "found", "unanswered")},
        "unanswered_by_reason": s.get("unanswered_by_reason", {}),
        "people": people.brief(report.get("people")),
        **({"directories": report["directories"], "address": report.get("address")} if report.get("directories") else {}),
        "accounts": accounts[:max_accounts],
        "accounts_left_out_of_this_reply": max(0, len(accounts) - max_accounts),
        "unconfirmed": [{"platform": r.get("platform"), "url": r.get("url")}
                        for r in report.get("unconfirmed", [])],
        "switched_off_sites": len(report.get("left_out", [])),
        "seconds": report.get("seconds"),
        "note": ("Every account here was re-checked against made-up names. "
                 "Sites in 'unanswered' gave no clear answer: an account there "
                 "would not be listed."),
    }


def _purpose(purpose: str) -> str:
    p = " ".join(str(purpose or "").split())
    if len(p) < MIN_PURPOSE:
        raise ValueError("say why this lookup is made (purpose, at least "
                         f"{MIN_PURPOSE} characters), for example 'my own accounts'")
    return p


def _progress(ctx) -> Optional[Any]:
    """A progress callback that forwards to the client, at most about 50 times."""
    if ctx is None:
        return None
    loop = asyncio.get_running_loop()
    last = {"step": -1}

    def cb(done: int, total: int) -> None:
        step = int(done * 50 / max(total, 1))
        if step != last["step"]:
            last["step"] = step
            loop.create_task(ctx.report_progress(done, total, f"{done} of {total} sites"))
    return cb


async def scan_username(username: str, purpose: str, sources: str = "all",
                        nsfw: bool = False, ctx=None) -> Dict:
    """Find where a username has an account. sources: 'all' (about 23,000
    sites, several minutes), 'builtin' (56 well-known sites, fast), or any of
    wmn, sherlock, maigret, fediverse, comma separated."""
    report = await api.scan(username, sources=sources, nsfw=nsfw,
                            purpose=_purpose(purpose), progress_cb=_progress(ctx))
    return brief(report)


async def scan_email(email: str, purpose: str, holehe: bool = False, ctx=None) -> Dict:
    """Find where an email address has an account: Gravatar, and with
    holehe=True the holehe checks (never the ones that send a password reset)."""
    report = await api.scan_email(email, holehe=holehe, purpose=_purpose(purpose),
                                  progress_cb=_progress(ctx))
    return brief(report)


async def compare_usernames(first: str, second: str, purpose: str, ctx=None) -> Dict:
    """Do two usernames belong to one person? Scans both on the best-known
    sites and compares what the accounts say. "nothing ties them" does not
    mean two people: most profiles say nothing."""
    from helix_osint import many
    purpose = _purpose(purpose)
    platforms = await many.site_map(dict.fromkeys(SOURCES, True), quick=True)
    return await many.compare(first, second, platforms, purpose=purpose)


async def status() -> Dict:
    """Helix's version and the state of its left-out list."""
    return {"version": __version__, "left_out_list": api.left_out_status(),
            "sources": list(SOURCES)}


def build_server():
    """The MCP server object, on the installed MCP library (version 1 or 2)."""
    try:
        from mcp.server.mcpserver import Context, MCPServer as Server   # mcp 2
        from mcp.server.mcpserver.exceptions import ToolError
        server = Server("helix", instructions=INSTRUCTIONS, version=__version__)
    except ImportError:
        try:
            from mcp.server.fastmcp import Context, FastMCP as Server   # mcp 1
            from mcp.server.fastmcp.exceptions import ToolError
        except ImportError as e:
            raise RuntimeError('the MCP server needs: pip install "helix-osint[mcp]"') from e
        server = Server("helix", instructions=INSTRUCTIONS)

    async def answer(coro):
        """A refused lookup reaches the caller with its reason."""
        try:
            return await coro
        except (ValueError, RuntimeError, api.LeftOut) as e:
            raise ToolError(str(e)) from e

    @server.tool(name="scan_username")
    async def _scan_username(username: str, purpose: str, sources: str = "all",
                             nsfw: bool = False, ctx: Context = None) -> Dict:
        """Find where a username has an account. Every hit is re-checked live
        against made-up names. purpose: why this lookup is made (required).
        sources: 'all' (about 23,000 sites, several minutes), 'builtin' (56
        well-known sites, fast), or any of wmn, sherlock, maigret, fediverse,
        comma separated."""
        return await answer(scan_username(username, purpose, sources, nsfw, ctx))

    @server.tool(name="scan_email")
    async def _scan_email(email: str, purpose: str, holehe: bool = False,
                          ctx: Context = None) -> Dict:
        """What is public about an email address: Gravatar, GitHub, ORCID,
        Launchpad, PGP keys and mailing lists, each marked as written by its
        owner or by anyone. Its owner is not told (holehe=True
        adds the holehe checks, never those that send a password reset).
        purpose: why this lookup is made (required)."""
        return await answer(scan_email(email, purpose, holehe, ctx))

    @server.tool(name="compare_usernames")
    async def _compare(first: str, second: str, purpose: str, ctx: Context = None) -> Dict:
        """Do two usernames belong to one person? Scans both on about 860
        well-known sites (two minutes or so) and compares what the accounts
        say about themselves. "nothing ties them" does not mean two people.
        purpose: why this lookup is made (required)."""
        return await answer(compare_usernames(first, second, purpose, ctx))

    @server.tool(name="helix_status")
    async def _status() -> Dict:
        """Helix's version and whether its left-out list is up to date."""
        return await status()

    return server


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv and argv[0] in ("-V", "--version"):
        print(f"Helix {__version__}")
        return 0
    try:
        server = build_server()
    except RuntimeError as e:
        print(f"helix-mcp: {e}", file=sys.stderr)
        return 2
    server.run("stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
