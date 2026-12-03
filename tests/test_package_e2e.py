"""End-to-end test suite for the standalone `integrity-web-gate` package.

Covers:
  - Package metadata & 25 built-in declarative JSON recipes
  - CLI subcommands (`doctor`, `recipes`, `probe`, `fetch`, `extract`, `learn`, `fleet`, `record`, `replay`)
  - MCP JSON-RPC 2.0 server (`initialize`, `tools/list`, `tools/call`)
  - Async fleet engine (`AsyncFleetRunner`)
  - Declarative recipe auto-learner (`RecipeLearner`)
  - Security firewall (SSRF, IPv4-mapped IPv6, SecretScrubber, GO gate, fail-closed CAPTCHA, PathJail)
  - Compliant human handoff (`SessionStore`, `HumanHandoffCoordinator`)
  - Transactional write (`plan -> apply -> rollback`)
  - Zero private-data leak verification across the entire standalone repository
"""
from __future__ import annotations

import asyncio
import base64
import http.server
import json
import re
import socketserver
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC = _REPO_ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from integrity_web_gate import (  # noqa: E402
    AsyncFleetRunner,
    AsyncUniversalTransport,
    ChallengeBlockedError,
    DriverRecipe,
    FleetTask,
    GoRequiredError,
    HumanHandoffCoordinator,
    NetworkPolicy,
    PathJail,
    PathJailError,
    RecipeLearner,
    SecretScrubber,
    SessionStore,
    SSRFBlockedError,
    SwissArmyDriver,
    UniversalDriverRegistry,
    WebDriverMcpServer,
    __version__,
)
from integrity_web_gate.cli import main as cli_main  # noqa: E402


class _State:
    def __init__(self) -> None:
        self.mode = "off"


def _make_handler(state: _State):
    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                html = (
                    "<!doctype html><html><head><title>Test Panel</title></head>"
                    "<body><h1>Test Panel</h1>"
                    "<table><tr><th>Name</th><th>State</th></tr>"
                    "<tr><td>worker-1</td><td>up</td></tr></table></body></html>"
                )
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            elif self.path == "/api/status":
                self._send(200, json.dumps({"ok": True, "mode": state.mode}).encode("utf-8"))
            elif self.path == "/challenge":
                html = (
                    "<html><head><title>Just a moment...</title></head>"
                    "<body><div class='cf-turnstile'></div></body></html>"
                )
                self._send(403, html.encode("utf-8"), "text/html; charset=utf-8")
            else:
                self._send(404, b'{"error":"not_found"}')

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(n) if n > 0 else b"{}"
            if self.path == "/api/status":
                data = json.loads(raw.decode("utf-8"))
                if "mode" in data:
                    state.mode = str(data["mode"])
                self._send(200, json.dumps({"ok": True, "mode": state.mode}).encode("utf-8"))
            else:
                self._send(404, b'{"error":"not_found"}')

    return _Handler


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


@pytest.fixture()
def local_server():
    state = _State()
    srv = _ThreadedServer(("127.0.0.1", 0), _make_handler(state))
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield url, state
    finally:
        srv.shutdown()
        srv.server_close()


def test_version_and_25_builtin_recipes():
    assert __version__ == "0.2.0"
    reg = UniversalDriverRegistry()
    drivers = reg.list_drivers()
    recipe_names = [d["name"] for d in drivers if d["kind"] == "recipe"]
    assert len(recipe_names) == 25
    assert "generic_json_api" in recipe_names
    assert "prometheus_metrics" in recipe_names
    assert "des1210_iss" in recipe_names
    assert all("human" not in n.lower() for n in recipe_names)


def test_cli_doctor_recipes_fetch_extract_learn_fleet_record_replay(local_server, tmp_path, capsys, monkeypatch):
    url, _ = local_server

    # Zero-arg runs doctor
    assert cli_main([]) == 0
    assert "integrity-web-gate 0.2.0 doctor: OK" in capsys.readouterr().out

    # doctor --json
    assert cli_main(["doctor", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True
    assert doc["tier2_recipes"] == 25

    # recipes --json
    assert cli_main(["recipes", "--json"]) == 0
    recs = json.loads(capsys.readouterr().out)
    assert len(recs) == 25

    # fetch --json
    assert cli_main(["fetch", url, "--path", "/api/status", "--allow-loopback", "--json"]) == 0
    fetched = json.loads(capsys.readouterr().out)
    assert fetched["status"] == 200
    assert json.loads(fetched["body"])["ok"] is True

    # extract markdown
    assert cli_main(["extract", url, "--path", "/", "--type", "markdown", "--allow-loopback"]) == 0
    assert "Test Panel" in capsys.readouterr().out

    # learn
    monkeypatch.chdir(tmp_path)
    learned_file = tmp_path / "learned.json"
    assert (
        cli_main(
            [
                "learn",
                url,
                "--name",
                "cli_learned_panel",
                "--path",
                "/",
                "--out",
                str(learned_file),
                "--allow-loopback",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert learned_file.is_file()
    reloaded = DriverRecipe.from_json_file(learned_file)
    assert reloaded.name == "cli_learned_panel"

    # fleet
    assert (
        cli_main(
            [
                "fleet",
                f"{url}/api/status",
                f"{url}/",
                "--concurrency",
                "4",
                "--allow-loopback",
                "--json",
            ]
        )
        == 0
    )
    fleet_out = json.loads(capsys.readouterr().out)
    assert fleet_out["summary"]["total"] == 2
    assert fleet_out["summary"]["succeeded"] == 2

    # record & replay
    cassette = tmp_path / "rec.json"
    assert (
        cli_main(
            [
                "record",
                url,
                "--out",
                str(cassette),
                "--path",
                "/api/status",
                "--allow-loopback",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert cassette.is_file()

    assert cli_main(["replay", str(cassette), "--path", "/api/status"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["status"] == 200
    assert json.loads(rep["body"])["ok"] is True


def test_mcp_server_e2e(local_server, tmp_path):
    url, _ = local_server
    mcp = WebDriverMcpServer(allow_loopback=True, allow_private=True, workspace_root=tmp_path)

    init = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "integrity-web-gate-mcp"
    assert init["result"]["serverInfo"]["version"] == "0.2.0"

    tools = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = {t["name"] for t in tools["result"]["tools"]}
    assert {"web_probe", "web_fetch", "web_extract", "web_learn_recipe", "web_fleet_scan"} <= tool_names

    probe_res = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "web_probe", "arguments": {"url": f"{url}/"}},
        }
    )
    assert probe_res["result"]["isError"] is False

    ext = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "web_extract",
                "arguments": {"url": f"{url}/", "ext_type": "markdown"},
            },
        }
    )
    assert ext["result"]["isError"] is False
    assert "Test Panel" in str(ext["result"]["structuredContent"])

    learned = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "web_learn_recipe",
                "arguments": {"url": f"{url}/", "name": "mcp_learned"},
            },
        }
    )
    assert learned["result"]["isError"] is False
    assert learned["result"]["structuredContent"]["recipe"]["name"] == "mcp_learned"

    fleet = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "web_fleet_scan",
                "arguments": {"urls": [f"{url}/api/status", f"{url}/"], "mode": "fetch", "concurrency": 2},
            },
        }
    )
    assert fleet["result"]["isError"] is False


def test_async_fleet_runner(local_server):
    url, _ = local_server

    async def _run():
        policy = NetworkPolicy(allow_loopback=True, allow_private=True)
        transport = AsyncUniversalTransport(policy=policy, default_deadline_s=10.0)
        runner = AsyncFleetRunner(transport, max_concurrency=10)
        tasks = [FleetTask(task_id=f"t-{i}", url=f"{url}/api/status") for i in range(20)]
        results, summary = await runner.run(tasks)
        await transport.close()
        return results, summary

    results, summary = asyncio.run(_run())
    assert summary.total_tasks == 20
    assert summary.ok_count == 20
    assert summary.error_count == 0
    assert all(r.ok and r.status == 200 for r in results)


def test_recipe_learner_direct(local_server, tmp_path):
    url, _ = local_server
    with SwissArmyDriver(url, allow_loopback=True, allow_private=True) as drv:
        learner = RecipeLearner()
        rec_dict = learner.learn_from_url(drv, name="direct_learned", path="/")
        saved = learner.save_recipe(rec_dict, tmp_path / "direct_learned.json", root=tmp_path)
        loaded = DriverRecipe.from_json_file(saved)
        assert loaded.name == "direct_learned"
        assert loaded.tier in ("http", "auto", "browser")

        outside_abs = (tmp_path / "outside_cwd.json").resolve()
        if not outside_abs.is_relative_to(Path.cwd().resolve()):
            with pytest.raises(PathJailError):
                learner.save_recipe(rec_dict, outside_abs)


def test_security_firewall_and_transactional_writes(local_server, tmp_path):
    url, state = local_server

    # SSRF metadata IP blocked
    with pytest.raises(SSRFBlockedError):
        NetworkPolicy(allow_loopback=False, allow_private=False).resolve_and_pin(
            "http://169.254.169.254/latest/meta-data/"
        )

    # IPv4-mapped IPv6 loopback blocked
    with pytest.raises(SSRFBlockedError):
        NetworkPolicy(allow_loopback=False, allow_private=False).resolve_and_pin(
            "http://[::ffff:127.0.0.1]/"
        )

    # PathJail blocks traversal
    with pytest.raises(PathJailError):
        PathJail.safe_join(tmp_path, "../outside.json")

    # SecretScrubber masks auth/cookies
    scrubber = SecretScrubber()
    clean = scrubber.scrub_headers({"Authorization": "Bearer secret123", "Set-Cookie": "sid=abc"})
    assert "secret123" not in str(clean)
    assert "sid=abc" not in str(clean)

    # CAPTCHA fail-closed + transactional write plan -> GO -> apply -> rollback
    with SwissArmyDriver(url, allow_loopback=True, allow_private=True) as drv:
        with pytest.raises(ChallengeBlockedError):
            drv.fetch("/challenge")

        rec = DriverRecipe.from_dict(
            {
                "name": "tx_test",
                "version": "1.0",
                "tier": "http",
                "description": "Transactional test recipe",
                "extractors": {
                    "mode": {
                        "path": "/api/status",
                        "method": "GET",
                        "type": "jsonpath",
                        "query": "$.mode",
                    }
                },
                "writes": {
                    "set_mode": {
                        "pre_read": {"extractor": "mode"},
                        "request_template": {
                            "method": "POST",
                            "path": "/api/status",
                            "content_type": "application/json",
                            "body": {"mode": "{mode}"},
                        },
                        "expected": {"status_in": [200], "non_empty_body": True},
                        "rollback_template": {
                            "method": "POST",
                            "path": "/api/status",
                            "content_type": "application/json",
                            "body": {"mode": "off"},
                        },
                    }
                },
            }
        )
        drv.registry.register_recipe(rec)
        plan = drv.plan_write("set_mode", {"mode": "maintenance"}, recipe_name="tx_test")

        with pytest.raises(GoRequiredError):
            drv.apply_write(plan, owner_go=None)

        res = drv.apply_write(plan, owner_go="GO-TEST-2026-001", out_dir=tmp_path)
        assert res["ok"] is True
        assert state.mode == "maintenance"

        rb = json.loads((tmp_path / "rollback_plan.json").read_text(encoding="utf-8"))
        rb_res = drv.apply_write(rb, owner_go="GO-TEST-2026-RB-001")
        assert rb_res["ok"] is True
        assert state.mode == "off"


def test_human_handoff_session_store(tmp_path):
    store = SessionStore(tmp_path / "sessions")
    saved_path = store.save(
        "demo-sso",
        origin="https://console.example.com",
        cookies=[{"name": "sid", "value": "tok123", "domain": "console.example.com", "path": "/"}],
        ttl_s=3600,
    )
    assert saved_path.is_file()
    loaded = store.load("demo-sso")
    assert loaded is not None
    assert loaded.origin == "https://console.example.com"
    assert len(loaded.cookies) == 1
    assert "demo-sso" in store.list_keys()

    # Non-interactive coordinator fails closed on CAPTCHA/MFA challenge
    coord = HumanHandoffCoordinator(interactive=False, session_store=store)
    with pytest.raises(ChallengeBlockedError):
        coord.handle(ChallengeBlockedError("turnstile_detected"), url="https://console.example.com/login")


def test_zero_private_data_leaks():
    """Verify ZERO private/internal identifiers exist anywhere in the standalone repo."""
    encoded_terms = [
        "c3VibmV0b3Bz",
        "Ymtteg==",
        "bm9kZW55",
        "MTAuMTEu",
        "enAudWE=",
        "aHVtYW54",
        "dXJvYm9yb3M=",
        "dm0tc3RhdA==",
        "c2VjcmV0X2dldC5weQ==",
        "aXNoNTA=",
        "QzpcVXNlcnM=",
        "RDpcU3VibmV0T1BT",
    ]
    forbidden = [base64.b64decode(t).decode("utf-8") for t in encoded_terms]
    pat = re.compile("|".join(re.escape(f) for f in forbidden), re.I)

    hits: list[str] = []
    for p in _REPO_ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(
            part in {".git", ".pytest_cache", ".ruff_cache", "__pycache__", ".eggs", "build", "dist"}
            for part in p.parts
        ):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for i, line in enumerate(txt.splitlines(), 1):
            m = pat.search(line)
            if m:
                hits.append(f"{p.relative_to(_REPO_ROOT)}:L{i} matched {m.group(0)!r}")

    assert hits == [], f"Private data leak(s) detected: {hits}"
