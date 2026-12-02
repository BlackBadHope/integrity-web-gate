"""60-Second Self-Contained Quickstart for Integrity Web Gate.

Starts an ephemeral local HTTP server (`127.0.0.1:0`, zero external traffic) and
demonstrates all core capabilities end-to-end:
  1. `probe`    — auto-fingerprint target against 25 built-in recipes
  2. `learn`    — auto-learn a declarative JSON recipe from a live endpoint
  3. `extract`  — extract structured JSON & Markdown (80%+ fewer LLM tokens)
  4. `plan -> apply -> rollback` — transactional write firewall with Owner GO gate
  5. `record -> replay` — scrubbed offline cassette recording & replay
  6. Live MCP JSON-RPC 2.0 `tools/call` (`web_probe`, `web_extract`)

Run:
    python examples/quickstart_60s.py
"""
from __future__ import annotations

import http.server
import json
import socketserver
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from integrity_web_gate import (  # noqa: E402
    DriverRecipe,
    GoRequiredError,
    RecipeLearner,
    SwissArmyDriver,
    WebDriverMcpServer,
)


class _DemoState:
    def __init__(self) -> None:
        self.maintenance_mode = "off"


def _make_handler(state: _DemoState):
    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Server", "DemoControlPlane/1.0")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                html = (
                    "<!doctype html><html><head><title>Edge Control Plane</title></head>"
                    "<body><h1>Edge Control Plane</h1>"
                    "<table><tr><th>Service</th><th>Status</th></tr>"
                    "<tr><td>gateway</td><td>healthy</td></tr>"
                    "<tr><td>metrics</td><td>healthy</td></tr></table></body></html>"
                )
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            elif self.path == "/api/config":
                body = json.dumps(
                    {"service": "edge-gw", "maintenance_mode": state.maintenance_mode}
                ).encode("utf-8")
                self._send(200, body)
            elif self.path == "/metrics":
                body = b"# HELP http_requests_total Total requests\nhttp_requests_total 42\n"
                self._send(200, body, "text/plain; version=0.0.4")
            else:
                self._send(404, b'{"error":"not_found"}')

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(n) if n > 0 else b"{}"
            if self.path == "/api/config":
                data = json.loads(raw.decode("utf-8"))
                if "maintenance_mode" in data:
                    state.maintenance_mode = str(data["maintenance_mode"])
                body = json.dumps(
                    {"ok": True, "maintenance_mode": state.maintenance_mode}
                ).encode("utf-8")
                self._send(200, body)
            else:
                self._send(404, b'{"error":"not_found"}')

    return _Handler


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    state = _DemoState()
    server = _ThreadedServer(("127.0.0.1", 0), _make_handler(state))
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Auto-probe against 25 built-in declarative recipes
            with SwissArmyDriver(base_url, allow_loopback=True, allow_private=True) as drv:
                matches = drv.probe()
                top_names = [m.name for m in matches[:3]]
                print(f"[1/6] probe    -> top matches: {top_names}")

                # 2. Auto-learn a declarative JSON recipe from live endpoint
                learner = RecipeLearner()
                learned = learner.learn_from_url(drv, name="demo_control_plane", path="/")
                learned_path = learner.save_recipe(learned, tmp_dir / "demo_control_plane.json", root=tmp_dir)
                print(
                    f"[2/6] learn    -> generated recipe {learned['name']!r} "
                    f"({len(learned.get('extractors', {}))} extractors) at {learned_path.name}"
                )

                # 3. Extract structured table & Markdown
                tables = drv.extract(path="/", ext_type="html_table")
                md = drv.extract(path="/", ext_type="markdown")
                print(f"[3/6] extract  -> {len(tables)} table(s), {len(md)} markdown chars")

                # 4. Transactional write: Plan -> GO Gate -> Apply -> Rollback
                tx_recipe = DriverRecipe.from_dict(
                    {
                        "name": "demo_tx_api",
                        "version": "1.0",
                        "tier": "http",
                        "description": "Demo transactional config API",
                        "extractors": {
                            "config": {
                                "path": "/api/config",
                                "method": "GET",
                                "type": "jsonpath",
                                "query": "$.maintenance_mode",
                            }
                        },
                        "writes": {
                            "set_maintenance": {
                                "pre_read": {"extractor": "config"},
                                "request_template": {
                                    "method": "POST",
                                    "path": "/api/config",
                                    "content_type": "application/json",
                                    "body": {"maintenance_mode": "{mode}"},
                                },
                                "expected": {"status_in": [200], "non_empty_body": True},
                                "rollback_template": {
                                    "method": "POST",
                                    "path": "/api/config",
                                    "content_type": "application/json",
                                    "body": {"maintenance_mode": "off"},
                                },
                            }
                        },
                    }
                )
                drv.registry.register_recipe(tx_recipe)
                plan = drv.plan_write("set_maintenance", {"mode": "on"}, recipe_name="demo_tx_api")

                # Verify GO gate refuses unsigned apply
                try:
                    drv.apply_write(plan, owner_go=None)
                    raise AssertionError("Expected GoRequiredError without GO token")
                except GoRequiredError:
                    pass

                # Execute with explicit GO token
                res = drv.apply_write(
                    plan,
                    owner_go="GO-DEMO-2026-001",
                    out_dir=tmp_dir,
                )
                assert state.maintenance_mode == "on" and res["ok"] is True

                # Execute rollback from generated rollback plan
                rb_plan = json.loads((tmp_dir / "rollback_plan.json").read_text(encoding="utf-8"))
                rb_res = drv.apply_write(rb_plan, owner_go="GO-DEMO-2026-ROLLBACK")
                assert state.maintenance_mode == "off" and rb_res["ok"] is True
                print("[4/6] plan/apply/rollback -> GO gate enforced, applied 'on', rolled back to 'off'")

                # 5. Record scrubbed cassette -> Offline replay
                cassette_path = tmp_dir / "demo_cassette.json"
                drv.record_cassette(cassette_path)
                drv.fetch("/api/config")
                drv.save_cassette(cassette_path)

            with SwissArmyDriver(allow_loopback=True, allow_private=True) as offline_drv:
                offline_drv.replay_cassette(cassette_path)
                replayed = offline_drv.fetch("/api/config")
                assert json.loads(replayed.text)["service"] == "edge-gw"
                print(f"[5/6] record/replay -> offline replay OK ({len(replayed.raw_bytes)} bytes)")

            # 6. Live MCP JSON-RPC 2.0 tools/call
            mcp = WebDriverMcpServer(allow_loopback=True, allow_private=True, workspace_root=tmp_dir)
            init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            call_resp = mcp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "web_extract",
                        "arguments": {
                            "url": f"{base_url}/",
                            "ext_type": "markdown",
                        },
                    },
                }
            )
            assert init_resp["result"]["serverInfo"]["name"] == "integrity-web-gate-mcp"
            assert len(tools_resp["result"]["tools"]) >= 9
            assert call_resp["result"]["isError"] is False
            print(
                f"[6/6] mcp      -> {len(tools_resp['result']['tools'])} MCP tools live, "
                f"web_extract returned OK"
            )

        print("\nQuickstart 60s completed successfully!")
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
