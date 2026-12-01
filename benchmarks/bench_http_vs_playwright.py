"""Reproducible local benchmark: Tier-1 HTTP & Async Fleet vs Tier-3 Playwright Chromium.

100% local (`127.0.0.1:0` ephemeral server), zero external network traffic, zero mocks.
Measures:
  1. Tier-1 Sync HTTP (`SwissArmyDriver` / `UniversalTransport`) latency + Markdown/JSON tokens
  2. Tier-1 Async Fleet (`AsyncFleetRunner`) 200 concurrent requests throughput (req/s)
  3. Tier-3 Live Playwright Chromium (`BrowserEscalationAdapter`) cold/warm load + full DOM tokens
     + Browser-login -> `handoff_to_http()` -> Tier-1 post-login request latency
  4. Security & Safety Gate verification (SSRF, SecretScrubber, GO gate, fail-closed CAPTCHA)

Run:
    python benchmarks/bench_http_vs_playwright.py
"""
from __future__ import annotations

import asyncio
import http.server
import json
import platform
import socketserver
import statistics
import sys
import threading
import time
from pathlib import Path
from typing import Any

# Allow running directly from repo checkout without editable install
_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from integrity_web_gate.browser_adapter import BrowserConfig  # noqa: E402
from integrity_web_gate import (  # noqa: E402
    AsyncFleetRunner,
    AsyncUniversalTransport,
    BrowserEscalationAdapter,
    ChallengeBlockedError,
    DriverRecipe,
    FleetTask,
    GoRequiredError,
    NetworkPolicy,
    SSRFBlockedError,
    SecretScrubber,
    SwissArmyDriver,
    UniversalTransport,
    __version__,
    playwright_available,
)


def _build_realistic_doc_html() -> str:
    """Realistic enterprise HTML page with nav chrome, inline CSS/JS, and structured data."""
    nav_links = "".join(
        f'<li><a href="/docs/section-{i}" class="nav-link" data-track="nav-{i}">Section {i} Reference</a></li>'
        for i in range(1, 35)
    )
    rows = "".join(
        f"<tr><td>node-{i:02d}</td><td>us-east-1</td><td>active</td><td>{12 + (i % 7)}.4 ms</td><td>99.9{i % 9}%</td></tr>"
        for i in range(1, 21)
    )
    css_blob = "\n".join(
        f".ui-widget-{i} {{ display: flex; padding: {i % 8}px; border: 1px solid #e2e8f0; border-radius: 6px; }}"
        for i in range(1, 60)
    )
    js_blob = "\n".join(
        f"window.__APP_TELEMETRY_{i} = {{ id: 'evt_{i}', enabled: true, sampleRate: 0.25 }};"
        for i in range(1, 50)
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Cluster Health &amp; Service Topology</title>
  <style>{css_blob}</style>
  <script>{js_blob}</script>
</head>
<body>
  <header class="site-header"><nav><ul>{nav_links}</ul></nav></header>
  <main id="content">
    <h1>Cluster Health Overview</h1>
    <p>All 20 edge nodes are healthy and serving production traffic with zero packet loss.</p>
    <table id="nodes">
      <thead><tr><th>Node</th><th>Region</th><th>Status</th><th>Latency</th><th>SLO</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </main>
  <footer><p>Copyright 2026 Example Cloud Infrastructure. Build sha-9f8e7d6c.</p></footer>
</body>
</html>"""


_SPA_LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Console Sign In</title></head>
<body>
  <h1>Operations Console</h1>
  <form id="login-form" method="POST" action="/spa/login">
    <input id="user" name="user" type="text" value="">
    <input id="pass" name="pass" type="password" value="">
    <button id="submit-btn" type="submit">Sign In</button>
  </form>
</body>
</html>"""

_SPA_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Live SPA Dashboard</title></head>
<body>
  <div id="root"><p>Loading dashboard...</p></div>
  <script>
    fetch('/api/me').then(r => r.json()).then(data => {
      document.getElementById('root').innerHTML =
        '<h1>Welcome ' + data.user + '</h1>' +
        '<p id="hydrated-status">Role: ' + data.role + ' | Active Services: ' + data.services + '</p>';
    });
  </script>
</body>
</html>"""

_CHALLENGE_HTML = """<!DOCTYPE html>
<html><head><title>Just a moment...</title></head>
<body>
  <div class="cf-turnstile" data-sitekey="0x4AAAAAAABkMYinukE8n"></div>
  <p>Checking if the site connection is secure (Cloudflare)</p>
</body></html>"""

_DOC_HTML_BYTES = _build_realistic_doc_html().encode("utf-8")
_API_STATUS_BYTES = json.dumps(
    {
        "service": "edge-gateway",
        "status": "healthy",
        "version": "2.4.1",
        "nodes_online": 20,
        "p95_ms": 14.2,
    }
).encode("utf-8")


class _BenchHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str = "text/html; charset=utf-8",
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/api/status":
            self._send(200, _API_STATUS_BYTES, "application/json")
        elif self.path == "/docs/architecture":
            self._send(200, _DOC_HTML_BYTES, "text/html; charset=utf-8")
        elif self.path == "/spa/login":
            self._send(200, _SPA_LOGIN_HTML.encode("utf-8"))
        elif self.path == "/spa/dashboard":
            if "sid=demo-session-token-98765" not in (self.headers.get("Cookie") or ""):
                self._send(302, b"", extra_headers=[("Location", "/spa/login")])
                return
            self._send(200, _SPA_DASHBOARD_HTML.encode("utf-8"))
        elif self.path == "/api/me":
            if "sid=demo-session-token-98765" not in (self.headers.get("Cookie") or ""):
                self._send(401, b'{"error":"unauthorized"}', "application/json")
                return
            payload = json.dumps(
                {"authenticated": True, "user": "ops-admin", "role": "sre", "services": 20}
            ).encode("utf-8")
            self._send(200, payload, "application/json")
        elif self.path == "/challenge":
            self._send(403, _CHALLENGE_HTML.encode("utf-8"))
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        _ = self.rfile.read(length) if length > 0 else b""
        if self.path == "/spa/login":
            self._send(
                302,
                b"",
                extra_headers=[
                    ("Set-Cookie", "sid=demo-session-token-98765; Path=/; HttpOnly"),
                    ("Location", "/spa/dashboard"),
                ],
            )
        else:
            self._send(404, b"not found", "text/plain")


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((pct / 100.0) * (len(s) - 1)))))
    return s[idx]


def _est_tokens(text_or_bytes: str | bytes) -> int:
    n_chars = len(text_or_bytes.decode("utf-8", errors="replace") if isinstance(text_or_bytes, bytes) else text_or_bytes)
    return max(1, round(n_chars / 4.0))


def _bench_tier1_sync(base_url: str, iterations: int = 50) -> dict[str, Any]:
    latencies_ms: list[float] = []
    md_text = ""
    json_text = ""
    with SwissArmyDriver(base_url, allow_loopback=True, allow_private=True) as drv:
        # Warm-up
        drv.fetch("/docs/architecture")
        for _ in range(iterations):
            t0 = time.perf_counter()
            md_text = drv.extract(path="/docs/architecture", ext_type="markdown")
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        api_resp = drv.fetch("/api/status")
        api_ms = (time.perf_counter() - t0) * 1000.0
        json_text = api_resp.text

    md_bytes = len(md_text.encode("utf-8"))
    json_bytes = len(json_text.encode("utf-8"))
    return {
        "iterations": iterations,
        "avg_ms": round(statistics.mean(latencies_ms), 2),
        "p50_ms": round(_percentile(latencies_ms, 50), 2),
        "p95_ms": round(_percentile(latencies_ms, 95), 2),
        "api_json_ms": round(api_ms, 2),
        "extracted_markdown_bytes": md_bytes,
        "extracted_markdown_tokens_est": _est_tokens(md_text),
        "extracted_json_bytes": json_bytes,
        "extracted_json_tokens_est": _est_tokens(json_text),
    }


def _bench_tier1_async_fleet(base_url: str, total_requests: int = 200, concurrency: int = 40) -> dict[str, Any]:
    async def _run() -> dict[str, Any]:
        policy = NetworkPolicy(allow_loopback=True, allow_private=True)
        transport = AsyncUniversalTransport(policy=policy, default_deadline_s=15.0)
        runner = AsyncFleetRunner(transport, max_concurrency=concurrency)
        tasks = [
            FleetTask(task_id=f"req-{i}", url=f"{base_url}/api/status")
            for i in range(total_requests)
        ]
        t0 = time.perf_counter()
        results, summary = await runner.run(tasks)
        elapsed_s = time.perf_counter() - t0
        await transport.close()
        ok_count = sum(1 for r in results if r.ok and r.response and r.response.status == 200)
        return {
            "total_requests": total_requests,
            "concurrency": concurrency,
            "succeeded": ok_count,
            "failed": summary.error_count,
            "total_ms": round(elapsed_s * 1000.0, 2),
            "requests_per_sec": round(total_requests / max(elapsed_s, 1e-6), 1),
            "p50_ms": round(summary.p50_latency_ms, 2),
            "p95_ms": round(summary.p95_latency_ms, 2),
        }

    return asyncio.run(_run())


def _bench_tier3_playwright(base_url: str) -> dict[str, Any]:
    if not playwright_available():
        return {"available": False, "skipped": True}

    policy = NetworkPolicy(allow_loopback=True, allow_private=True)
    adapter = BrowserEscalationAdapter(
        config=BrowserConfig(headless=True),
        policy=policy,
    )
    try:
        # Cold launch + first page load
        t0 = time.perf_counter()
        page = adapter.launch()
        adapter.navigate(f"{base_url}/docs/architecture")
        cold_ms = (time.perf_counter() - t0) * 1000.0

        # Warm page loads (5 iterations)
        warm_times: list[float] = []
        raw_html = ""
        for _ in range(5):
            tw0 = time.perf_counter()
            raw_html = adapter.navigate(f"{base_url}/docs/architecture")
            warm_times.append((time.perf_counter() - tw0) * 1000.0)

        # Browser-login -> handoff_to_http() -> Tier-1 authenticated request
        tl0 = time.perf_counter()
        adapter.navigate(f"{base_url}/spa/login")
        page.fill("#user", "ops-admin")
        page.fill("#pass", "demo-secret")
        page.click("#submit-btn")
        page.wait_for_selector("#hydrated-status", timeout=5000)
        browser_login_ms = (time.perf_counter() - tl0) * 1000.0

        t_h0 = time.perf_counter()
        http_transport = UniversalTransport(base_url, policy=policy)
        handoff_info = adapter.handoff_to_http(
            cookie_jar=http_transport.cookie_jar,
            target=base_url,
        )
        post_login_resp = http_transport.request("GET", "/api/me")
        handoff_and_http_ms = (time.perf_counter() - t_h0) * 1000.0
        post_login_data = json.loads(post_login_resp.text)
        http_transport.close()

        raw_bytes = len(raw_html.encode("utf-8"))
        handed_cookies = int(handoff_info.get("cookies_imported", 0)) if isinstance(handoff_info, dict) else int(handoff_info)
        return {
            "available": True,
            "cold_launch_and_load_ms": round(cold_ms, 2),
            "warm_avg_ms": round(statistics.mean(warm_times), 2),
            "warm_p50_ms": round(_percentile(warm_times, 50), 2),
            "raw_html_bytes": raw_bytes,
            "raw_html_tokens_est": _est_tokens(raw_html),
            "browser_login_and_hydrate_ms": round(browser_login_ms, 2),
            "handoff_cookies_transferred": handed_cookies,
            "handoff_plus_tier1_post_login_ms": round(handoff_and_http_ms, 2),
            "post_login_authenticated": bool(post_login_data.get("authenticated")),
        }
    finally:
        adapter.close()


def _verify_security_gates(base_url: str) -> dict[str, bool]:
    # 1. SSRF metadata IP blocked
    ssrf_blocked = False
    try:
        NetworkPolicy(allow_loopback=False, allow_private=False).resolve_and_pin(
            "http://169.254.169.254/latest/meta-data/"
        )
    except SSRFBlockedError:
        ssrf_blocked = True

    # 2. SecretScrubber scrubs Set-Cookie and Authorization
    scrubber = SecretScrubber()
    scrubbed = scrubber.scrub_headers(
        {
            "Authorization": "Bearer sk-live-secret-token-99999",
            "Set-Cookie": "sid=super-secret-cookie; HttpOnly",
            "X-Public": "ok",
        }
    )
    secrets_scrubbed = (
        "sk-live-secret" not in str(scrubbed)
        and "super-secret-cookie" not in str(scrubbed)
        and scrubbed.get("X-Public") == "ok"
    )

    # 3. apply_write without GO refused
    go_refused = False
    dummy_plan = {
        "plan_version": "integrity-web-gate-plan/v2",
        "target": base_url,
        "recipe": "generic_json_api",
        "write_name": "update_setting",
        "preimage": {},
        "request": {"method": "POST", "path": "/api/status", "json": {"k": "v"}},
        "expected": {},
        "rollback": {},
    }
    with SwissArmyDriver(base_url, allow_loopback=True, allow_private=True) as drv:
        try:
            drv.apply_write(dummy_plan, owner_go=None)
        except GoRequiredError:
            go_refused = True

    # 4. CAPTCHA / anti-bot challenge fail-closed
    captcha_blocked = False
    with SwissArmyDriver(base_url, allow_loopback=True, allow_private=True) as drv:
        try:
            drv.fetch("/challenge")
        except ChallengeBlockedError:
            captcha_blocked = True

    return {
        "ssrf_169_254_169_254_blocked": ssrf_blocked,
        "headers_auth_and_cookie_scrubbed": secrets_scrubbed,
        "apply_without_go_refused": go_refused,
        "captcha_fail_closed": captcha_blocked,
    }


def main() -> int:
    server = _ThreadedHTTPServer(("127.0.0.1", 0), _BenchHandler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        tier1_sync = _bench_tier1_sync(base_url, iterations=50)
        tier1_fleet = _bench_tier1_async_fleet(base_url, total_requests=200, concurrency=40)
        tier3_pw = _bench_tier3_playwright(base_url)
        gates = _verify_security_gates(base_url)

        speedup_warm = None
        token_reduction_pct = None
        if tier3_pw.get("available"):
            speedup_warm = round(tier3_pw["warm_avg_ms"] / max(tier1_sync["avg_ms"], 0.01), 1)
            token_reduction_pct = round(
                (1.0 - (tier1_sync["extracted_markdown_tokens_est"] / max(tier3_pw["raw_html_tokens_est"], 1))) * 100.0,
                1,
            )

        results = {
            "package": "integrity-web-gate",
            "version": __version__,
            "python": platform.python_version(),
            "platform": sys.platform,
            "tier1_sync_http": tier1_sync,
            "tier1_async_fleet": tier1_fleet,
            "tier3_playwright_chromium": tier3_pw,
            "comparison": {
                "warm_speedup_tier1_vs_playwright_x": speedup_warm,
                "token_reduction_markdown_vs_raw_html_pct": token_reduction_pct,
            },
            "security_gates": gates,
        }

        out_path = Path(__file__).resolve().parent / "latest_results.json"
        out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(results, indent=2))
        assert all(gates.values()), f"Security gate failure: {gates}"
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
