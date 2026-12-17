"""helix --test-site: the daily site check for a contributor's definition."""

import argparse
import http.server
import json
import socket
import threading

import pytest

from helix_osint import cli, learn


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/good/"):
            ok = self.path == "/good/alice"
        elif self.path.startswith("/anything/"):
            ok = True                                  # says yes to every name
        else:
            ok = False
        name = self.path.rsplit("/", 1)[-1].encode()
        # A real profile names its user: Helix requires that of status-code sites.
        body = b"<html>profile of " + name + b"</html>" if ok else b"<html>no such user</html>"
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def base():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def site(base, path, **kw):
    return {"url": f"{base}/{path}/{{username}}", "method": "status_code", "found": [200],
            "category": "other", "color": "#888888", **kw}


@pytest.mark.asyncio
async def test_a_working_site_passes_every_step(base):
    result = await learn.test_site("Good", site(base, "good", known="alice"))
    assert result["ok"] is True
    assert [p for p, _ in result["steps"]] == [True, True, True, True]
    assert "found and confirmed by the control probe" in result["steps"][-1][1]
    line = json.loads("{" + result["line"] + "}")
    assert line["Good"]["known"] == "alice"


@pytest.mark.asyncio
async def test_a_site_that_finds_any_name_fails(base):
    result = await learn.test_site("Any", site(base, "anything", known="alice"))
    assert result["ok"] is False and result["line"] == ""
    assert any("reported as an account" in t for p, t in result["steps"] if not p)


@pytest.mark.asyncio
async def test_a_missing_known_account_and_a_bad_definition_fail(base):
    gone = await learn.test_site("Good", site(base, "good", known="bob"))
    assert gone["ok"] is False and "not found" in gone["steps"][-1][1]
    none = await learn.test_site("Good", site(base, "good"))
    assert none["ok"] is False and "no known account" in none["steps"][-1][1]
    bad = await learn.test_site("Bad", {"url": "not a url"})
    assert bad["ok"] is False and bad["steps"][0][1].startswith("not valid")


def test_definitions_are_read_in_either_shape(tmp_path):
    one = tmp_path / "one.json"
    one.write_text(json.dumps({"name": "Mine", "url": "https://mine.example/{username}"}))
    assert list(learn.read_definitions(str(one))) == ["Mine"]
    many = tmp_path / "many.json"
    many.write_text(json.dumps({"A": {"url": "https://a.example/{username}"},
                                "B": {"url": "https://b.example/{username}"}}))
    assert list(learn.read_definitions(str(many))) == ["A", "B"]
    with pytest.raises(ValueError):
        bad = tmp_path / "bad.json"
        bad.write_text("[1, 2]")
        learn.read_definitions(str(bad))


@pytest.mark.asyncio
async def test_the_command_reports_each_site_and_fails_when_one_does(base, tmp_path, capsys):
    f = tmp_path / "sites.json"
    f.write_text(json.dumps({"Good": site(base, "good", known="alice"),
                             "Any": site(base, "anything", known="alice")}))
    code = await cli.test_sites(argparse.Namespace(test_site=str(f), known=None))
    out = capsys.readouterr().out
    assert code == 1
    assert "Good works. Line for helix_osint/data/sites.json:" in out
    assert "Any does not pass yet." in out
