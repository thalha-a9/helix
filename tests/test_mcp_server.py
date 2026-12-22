"""
Helix as an MCP server, tried through a real MCP client in memory: the tools
it lists, a scan's short answer, and that a scan without a purpose or of a
left-out name is refused with its reason.
"""

import json

import pytest

pytest.importorskip("mcp")

from helix_osint import api, leftout, mcp_server  # noqa: E402

try:
    from mcp.client.client import Client                   # mcp 2
except ImportError:                                        # pragma: no cover
    Client = None

pytestmark = pytest.mark.skipif(Client is None, reason="needs the mcp 2 client")

REPORT = {
    "schema": api.SCHEMA, "target_type": "username", "username": "janeroe",
    "controls": 3, "as_browser": False, "purpose": "my own accounts",
    "started_utc": "2026-12-05T10:00:00+00:00", "finished_utc": "2026-12-05T10:01:00+00:00",
    "seconds": 60.0,
    "summary": {"attempted": 4, "answered": 2, "found": 1, "unanswered": 2,
                "unanswered_by_reason": {"timeout": 1, "bot-check page": 1}},
    "accounts": [{"platform": "GitHub", "url": "https://github.com/janeroe", "category": "dev",
                  "source": "builtin", "identity_confidence": "LOW",
                  "evidence": ["same username"], "found": True, "_page_text": "x"}],
    "unconfirmed": [{"platform": "Short", "url": "https://short.example/janeroe"}],
    "unanswered": [], "left_out": ["Dead"], "results": [],
}


@pytest.fixture
def fake_scan(monkeypatch):
    seen = {}

    async def scan(username, **kw):
        seen.update(kw, username=username)
        return dict(REPORT, purpose=kw.get("purpose"))
    monkeypatch.setattr(api, "scan", scan)
    return seen


def _data(result):
    return json.loads(result.content[0].text)


@pytest.mark.asyncio
async def test_the_server_lists_its_tools_and_asks_for_a_purpose():
    async with Client(mcp_server.build_server()) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    assert set(tools) == {"scan_username", "scan_email", "compare_usernames", "helix_status"}
    assert "purpose" in tools["compare_usernames"].input_schema["required"]
    assert "purpose" in tools["scan_username"].input_schema["required"]
    assert "purpose" in tools["scan_email"].input_schema["required"]
    assert "as_browser" not in json.dumps(tools["scan_username"].input_schema)


@pytest.mark.asyncio
async def test_a_scan_returns_only_what_a_caller_needs(fake_scan):
    async with Client(mcp_server.build_server()) as c:
        r = await c.call_tool("scan_username", {"username": "janeroe", "purpose": "my own accounts",
                                                "sources": "builtin"})
    assert not r.is_error
    d = _data(r)
    assert d["username"] == "janeroe" and d["purpose"] == "my own accounts"
    assert d["summary"] == {"attempted": 4, "answered": 2, "found": 1, "unanswered": 2}
    assert d["unanswered_by_reason"] == {"timeout": 1, "bot-check page": 1}
    assert d["accounts"] == [{"platform": "GitHub", "url": "https://github.com/janeroe",
                              "category": "dev", "source": "builtin",
                              "identity_confidence": "LOW", "evidence": ["same username"]}]
    assert d["unconfirmed"] == [{"platform": "Short", "url": "https://short.example/janeroe"}]
    assert d["switched_off_sites"] == 1 and "no clear answer" in d["note"]
    assert fake_scan["sources"] == "builtin" and fake_scan["purpose"] == "my own accounts"
    assert "as_browser" not in fake_scan                    # browser mode never from here


@pytest.mark.asyncio
async def test_no_purpose_no_scan(fake_scan):
    async with Client(mcp_server.build_server()) as c:
        r = await c.call_tool("scan_username", {"username": "janeroe", "purpose": " ok "})
    assert r.is_error and "purpose" in r.content[0].text
    assert fake_scan == {}


@pytest.mark.asyncio
async def test_a_left_out_name_is_refused_with_its_reason(monkeypatch):
    async def offline(*a, **k):
        return False
    monkeypatch.setattr(leftout, "refresh", offline)
    monkeypatch.setattr(leftout, "load", lambda: {leftout.token("janeroe")})
    async with Client(mcp_server.build_server()) as c:
        r = await c.call_tool("scan_username", {"username": "janeroe", "purpose": "my own accounts",
                                                "sources": "builtin"})
    assert r.is_error and "left-out list" in r.content[0].text


@pytest.mark.asyncio
async def test_status_reports_the_version_and_the_list():
    async with Client(mcp_server.build_server()) as c:
        d = _data(await c.call_tool("helix_status", {}))
    assert d["version"] == api.__version__
    assert "entries" in d["left_out_list"] and "all" in d["sources"]


def test_the_command_prints_help_and_version(capsys):
    assert mcp_server.main(["--version"]) == 0
    assert api.__version__ in capsys.readouterr().out
    assert mcp_server.main(["--help"]) == 0
    assert "helix-mcp" in capsys.readouterr().out
