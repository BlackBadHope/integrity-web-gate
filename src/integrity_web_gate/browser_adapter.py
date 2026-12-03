"""Tier-3 Optional Pluggable Browser Escalation Adapter (Playwright / CDP).

Design invariants:
- ZERO top-level Playwright import! Availability is probed strictly via
  ``importlib.util.find_spec("playwright")``.
- Fail-closed on CAPTCHA / anti-bot challenges (``ChallengeBlockedError``) — ZERO bypass.
- Route-level firewall blocks ``file://``, ``chrome://``, ``javascript:``, SSRF /
  disallowed origins, and ``ACTION_DENY`` patterns.
- Strips forbidden Chrome flags (``--no-sandbox``, ``--disable-web-security``, etc.).
- Fully unit-testable with fake Page/Context objects without launching Chrome.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import inspect
import re
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .parsers import DomExtractor

try:
    from .security import (
        ChallengeBlockedError as _CoreChallengeBlockedError,
    )
    from .security import (
        SSRFBlockedError as _CoreSSRFBlockedError,
    )
except Exception:  # pragma: no cover - security.py may be loaded later
    _CoreChallengeBlockedError = None
    _CoreSSRFBlockedError = None


if _CoreChallengeBlockedError is not None:
    ChallengeBlockedError = _CoreChallengeBlockedError
else:
    class ChallengeBlockedError(RuntimeError):  # type: ignore[no-redef]
        """Raised fail-closed when a CAPTCHA / anti-bot challenge is detected."""


if _CoreSSRFBlockedError is not None:
    SSRFBlockedError = _CoreSSRFBlockedError
else:
    class SSRFBlockedError(PermissionError):  # type: ignore[no-redef]
        """Raised when an SSRF or disallowed network endpoint is targeted."""


class BrowserUnavailableError(RuntimeError):
    """Raised when Tier-3 browser escalation is requested without Playwright installed."""


class BrowserPolicyBlockedError(PermissionError):
    """Raised when a browser navigation or sub-request violates NetworkPolicy/ACTION_DENY."""


# ---------------------------------------------------------------------------
# Lazy Playwright probe & Chrome flag sanitization
# ---------------------------------------------------------------------------

def playwright_available() -> bool:
    """Return True iff the ``playwright`` package is importable, without importing it."""
    return importlib.util.find_spec("playwright") is not None


FORBIDDEN_CHROME_FLAGS: frozenset[str] = frozenset(
    {
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-gpu-sandbox",
        "--disable-seccomp-filter-sandbox",
        "--disable-namespace-sandbox",
        "--disable-web-security",
        "--allow-running-insecure-content",
        "--ignore-certificate-errors",
        "--disable-site-isolation-trials",
        "--remote-allow-origins=*",
        "--no-zygote",
        "--host-resolver-rules",
        "--proxy-server",
        "--proxy-pac-url",
        "--remote-debugging-address",
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--unsafely-treat-insecure-origin-as-secure",
        "--explicitly-allowed-ports",
    }
)

_FORBIDDEN_FLAG_PREFIXES: tuple[str, ...] = (
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-gpu-sandbox",
    "--disable-seccomp-filter-sandbox",
    "--disable-namespace-sandbox",
    "--disable-web-security",
    "--allow-running-insecure-content",
    "--ignore-certificate-errors",
    "--disable-site-isolation-trials",
    "--remote-allow-origins=",
    "--no-zygote",
    "--host-resolver-rules",
    "--proxy-server",
    "--proxy-pac-url",
    "--remote-debugging-address",
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--unsafely-treat-insecure-origin-as-secure",
    "--explicitly-allowed-ports",
)

_CDP_ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_CDP_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_cdp_url(cdp_url: str) -> str:
    """Allow ONLY http/https/ws/wss CDP endpoints on explicit loopback (127.0.0.1, localhost, [::1])."""
    raw = (cdp_url or "").strip()
    if not raw:
        raise SSRFBlockedError("Empty CDP URL")
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _CDP_ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"CDP URL scheme {scheme!r} not allowed (only http/https/ws/wss)")
    host = (parsed.hostname or "").lower().strip("[]")
    if host not in _CDP_LOOPBACK_HOSTS:
        raise SSRFBlockedError(
            f"Remote/non-loopback CDP URL host {host!r} blocked; only 127.0.0.1, localhost, [::1] allowed"
        )
    return raw


def sanitize_launch_args(args: Iterable[str]) -> list[str]:
    """Strip any forbidden/unsafe Chrome flags from launch arguments."""
    clean: list[str] = []
    for raw in args:
        arg = str(raw).strip()
        if not arg:
            continue
        low = arg.lower()
        flag_name = low.split("=", 1)[0]
        if low in FORBIDDEN_CHROME_FLAGS or flag_name in FORBIDDEN_CHROME_FLAGS:
            continue
        if any(low.startswith(pref) for pref in _FORBIDDEN_FLAG_PREFIXES):
            continue
        clean.append(arg)
    return clean


@dataclass
class BrowserConfig:
    headless: bool = False
    ghost_hide: bool = True
    cdp_url: str | None = None
    user_data_dir: Path | None = None
    timeout_s: float = 30.0
    enable_sandbox: bool = True
    debounce_ms: int = 800
    max_recovery_retries: int = 1
    extra_args: tuple[str, ...] = ()
    channel: str | None = None
    executable_path: str | None = None


# ---------------------------------------------------------------------------
# Win32 Ghost-Hide & Kill-on-Close Job Object helpers (Windows-only guarded)
# ---------------------------------------------------------------------------

def ghost_hide_hwnd(hwnd: int) -> bool:
    """Hide a top-level Win32 window without closing it (SW_HIDE=0)."""
    if sys.platform != "win32" or not hwnd:
        return False
    try:
        import ctypes

        user32 = ctypes.windll.user32
        SW_HIDE = 0
        return bool(user32.ShowWindow(int(hwnd), SW_HIDE))
    except Exception:
        return False


def show_hwnd(hwnd: int) -> bool:
    """Restore a hidden Win32 window (SW_SHOW=5)."""
    if sys.platform != "win32" or not hwnd:
        return False
    try:
        import ctypes

        user32 = ctypes.windll.user32
        SW_SHOW = 5
        return bool(user32.ShowWindow(int(hwnd), SW_SHOW))
    except Exception:
        return False


class Win32KillOnCloseJob:
    """Best-effort Win32 Job Object with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``."""

    def __init__(self) -> None:
        self._handle: int | None = None
        if sys.platform != "win32":
            return
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                return

            class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_uint64),
                    ("WriteOperationCount", ctypes.c_uint64),
                    ("OtherOperationCount", ctypes.c_uint64),
                    ("ReadTransferCount", ctypes.c_uint64),
                    ("WriteTransferCount", ctypes.c_uint64),
                    ("OtherTransferCount", ctypes.c_uint64),
                ]

            class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
            JobObjectExtendedLimitInformation = 9
            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = kernel32.SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if ok:
                self._handle = int(handle)
            else:
                kernel32.CloseHandle(handle)
        except Exception:
            self._handle = None

    @property
    def active(self) -> bool:
        return self._handle is not None

    def assign_pid(self, pid: int) -> bool:
        if sys.platform != "win32" or not self._handle or pid <= 0:
            return False
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            PROCESS_SET_QUOTA = 0x0100
            PROCESS_TERMINATE = 0x0001
            proc = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
            if not proc:
                return False
            try:
                return bool(kernel32.AssignProcessToJobObject(self._handle, proc))
            finally:
                kernel32.CloseHandle(proc)
        except Exception:
            return False

    def close(self) -> None:
        if sys.platform == "win32" and self._handle:
            try:
                import ctypes

                ctypes.windll.kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


# ---------------------------------------------------------------------------
# Built-in fallback challenge signatures (used alongside core.security)
# ---------------------------------------------------------------------------

_FALLBACK_CHALLENGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cloudflare_turnstile", re.compile(r"challenges\.cloudflare\.com/turnstile|cf-turnstile", re.I)),
    ("cloudflare_challenge", re.compile(r"Just a moment\.\.\.|cf-browser-verification|__cf_chl_", re.I)),
    ("recaptcha", re.compile(r"www\.google\.com/recaptcha|g-recaptcha", re.I)),
    ("hcaptcha", re.compile(r"js\.hcaptcha\.com|h-captcha", re.I)),
    ("altcha", re.compile(r"altcha-widget|altcha\.org", re.I)),
    ("human_verify", re.compile(r"verify you are human|complete the security check|are you a robot", re.I)),
)

_BLOCKED_SCHEMES: frozenset[str] = frozenset(
    {"file", "chrome", "chrome-extension", "javascript", "vbscript", "data", "ftp", "ws", "wss"}
)


def _is_target_closed_error(exc: BaseException) -> bool:
    name = type(exc).__name__
    if name == "TargetClosedError":
        return True
    msg = str(exc).lower()
    return (
        "targetclosederror" in msg
        or "target page, context or browser has been closed" in msg
        or "browser has been closed" in msg
    )


def _register_secret(scrubber: Any, value: str) -> None:
    if scrubber is None or not value:
        return
    for meth in ("register", "register_secret", "add_secret", "taint", "add"):
        fn = getattr(scrubber, meth, None)
        if callable(fn):
            try:
                fn(value)
                return
            except Exception:
                pass


# ---------------------------------------------------------------------------
# BrowserEscalationAdapter
# ---------------------------------------------------------------------------

class BrowserEscalationAdapter:
    """Tier-3 Pluggable Browser Escalation Adapter with route firewall & fail-closed CAPTCHA."""

    def __init__(
        self,
        config: BrowserConfig | None = None,
        *,
        policy: Any = None,
        scrubber: Any = None,
        challenge_detector: Any = None,
        action_deny: Iterable[str] = (),
        recovery_hook: Callable[[], Any] | None = None,
    ) -> None:
        self.config = config or BrowserConfig()
        self.policy = policy
        self.scrubber = scrubber
        self.challenge_detector = challenge_detector
        self.action_deny: tuple[str, ...] = tuple(str(p).lower() for p in action_deny if p)
        self._recovery_hook = recovery_hook

        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._job: Win32KillOnCloseJob | None = None
        self.recovery_count: int = 0
        self.blocked_routes: list[dict[str, str]] = []

    def attach(self, *, context: Any = None, page: Any = None, browser: Any = None) -> None:
        """Attach pre-built or mock browser/context/page objects (enables zero-Chrome testing)."""
        if browser is not None:
            self._browser = browser
        if context is not None:
            self._context = context
        if page is not None:
            self._page = page

    # ---- Route-level firewall ----

    def check_route_url(self, url: str, method: str = "GET") -> tuple[bool, str]:
        """Validate a browser URL/method against scheme allowlist, ACTION_DENY, and NetworkPolicy."""
        raw_url = (url or "").strip()
        if not raw_url:
            return False, "empty URL"

        parsed = urlparse(raw_url)
        scheme = (parsed.scheme or "").lower()
        if scheme in _BLOCKED_SCHEMES:
            return False, f"blocked scheme: {scheme}://"
        if scheme not in ("http", "https"):
            return False, f"unsupported scheme: {scheme or '<missing>'}"

        low_url = raw_url.lower()
        for denied in self.action_deny:
            if denied and denied in low_url:
                return False, f"blocked by ACTION_DENY pattern: {denied!r}"

        if self.policy is not None:
            # Primary integration with core.security.NetworkPolicy
            resolve_fn = getattr(self.policy, "resolve_and_pin", None)
            if callable(resolve_fn):
                try:
                    resolve_fn(raw_url)
                except Exception as exc:
                    return False, f"NetworkPolicy blocked: {exc}"
                check_path_fn = getattr(self.policy, "check_request_path", None)
                if callable(check_path_fn):
                    req_path = parsed.path or "/"
                    if parsed.query:
                        req_path = f"{req_path}?{parsed.query}"
                    try:
                        check_path_fn(method.upper(), req_path)
                    except Exception as exc:
                        return False, f"NetworkPolicy path blocked: {exc}"
            else:
                # Fallback for custom/mock policies
                for meth_name in ("check_url", "validate_url", "enforce_url", "check_request"):
                    fn = getattr(self.policy, meth_name, None)
                    if callable(fn):
                        try:
                            sig = inspect.signature(fn)
                            if len(sig.parameters) >= 2:
                                res = fn(raw_url, method.upper())
                            else:
                                res = fn(raw_url)
                            if isinstance(res, tuple) and len(res) >= 1 and isinstance(res[0], bool):
                                if not res[0]:
                                    reason = str(res[1]) if len(res) > 1 else "blocked by NetworkPolicy"
                                    return False, reason
                            elif res is False:
                                return False, "blocked by NetworkPolicy"
                        except Exception as exc:
                            return False, f"NetworkPolicy blocked: {exc}"
                        break

        return True, "ok"

    def enforce_route_url(self, url: str, method: str = "GET") -> None:
        allowed, reason = self.check_route_url(url, method)
        if not allowed:
            raise BrowserPolicyBlockedError(f"Browser route blocked ({method} {url}): {reason}")

    # ---- Fail-closed CAPTCHA / anti-bot detection ----

    def check_challenge(
        self,
        url: str,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: str = "",
    ) -> None:
        """Fail-closed challenge check. Raises ChallengeBlockedError; NEVER bypasses."""
        hdrs = headers or {}
        if self.challenge_detector is not None:
            assert_fn = getattr(self.challenge_detector, "assert_no_challenge", None)
            if callable(assert_fn):
                assert_fn(status, hdrs, body, url=url)
            else:
                for meth_name in ("check", "detect", "inspect", "check_response"):
                    fn = getattr(self.challenge_detector, meth_name, None)
                    if callable(fn):
                        res = fn(status, hdrs, body, url=url)
                        if res:
                            raise ChallengeBlockedError(
                                f"Challenge detected at {url}: {res}"
                            )
                        break

        # Built-in fail-closed check (defense-in-depth)
        if status in (403, 429, 503):
            cf_mitigated = hdrs.get("cf-mitigated") or hdrs.get("Cf-Mitigated") or ""
            if "challenge" in cf_mitigated.lower():
                raise ChallengeBlockedError(f"Cloudflare challenge header at {url}")

        if body:
            for name, pat in _FALLBACK_CHALLENGE_PATTERNS:
                if pat.search(body):
                    raise ChallengeBlockedError(
                        f"Anti-bot/CAPTCHA challenge ({name}) detected at {url}; fail-closed"
                    )

    # ---- Launch / Lifecycle (strictly lazy Playwright import) ----

    def launch(self) -> Any:
        """Lazily import Playwright and launch/connect Chromium with sanitized args."""
        if not playwright_available():
            raise BrowserUnavailableError(
                "Playwright is not installed; install playwright to enable Tier-3 browser escalation"
            )
        from playwright.sync_api import sync_playwright

        raw_args = list(self.config.extra_args)
        safe_args = sanitize_launch_args(raw_args)

        launch_kwargs: dict[str, Any] = {
            "headless": self.config.headless,
            "args": safe_args,
            "chromium_sandbox": self.config.enable_sandbox,
        }
        if self.config.channel:
            launch_kwargs["channel"] = self.config.channel
        if self.config.executable_path:
            launch_kwargs["executable_path"] = self.config.executable_path

        def _launch_with_channel_fallback(launcher: Callable[..., Any], *pos_args: Any) -> Any:
            try:
                return launcher(*pos_args, **launch_kwargs)
            except Exception as first_exc:
                msg = str(first_exc).lower()
                if (
                    "executable doesn't exist" not in msg
                    or self.config.channel
                    or self.config.executable_path
                ):
                    raise
                for fallback_channel in ("chrome", "msedge"):
                    try:
                        return launcher(*pos_args, **launch_kwargs, channel=fallback_channel)
                    except Exception:
                        continue
                raise first_exc

        self._job = Win32KillOnCloseJob()
        self._playwright = sync_playwright().start()

        try:
            if self.config.cdp_url:
                cdp_url = validate_cdp_url(self.config.cdp_url)
                self._browser = self._playwright.chromium.connect_over_cdp(cdp_url)
                self._context = self._browser.new_context()
            elif self.config.user_data_dir is not None:
                self._context = _launch_with_channel_fallback(
                    self._playwright.chromium.launch_persistent_context,
                    str(self.config.user_data_dir),
                )
            else:
                self._browser = _launch_with_channel_fallback(
                    self._playwright.chromium.launch
                )
                self._context = self._browser.new_context()

            # Install route-level firewall on the context
            def _route_handler(route: Any) -> None:
                req = route.request
                allowed, reason = self.check_route_url(req.url, req.method)
                if not allowed:
                    self.blocked_routes.append(
                        {"url": req.url, "method": req.method, "reason": reason}
                    )
                    route.abort("blockedbyclient")
                else:
                    route.continue_()

            self._context.route("**/*", _route_handler)
            self._page = self._context.new_page()
            self._page.set_default_timeout(int(self.config.timeout_s * 1000))
            return self._page
        except Exception:
            self.close()
            raise

    def fetch_page(
        self,
        url: str,
        *,
        wait_stable: bool = True,
        debounce_ms: int | None = None,
        timeout_s: float | None = None,
    ) -> str:
        """Navigate to URL (auto-launching if needed), enforce firewall/CAPTCHA, and optionally debounce DOM."""
        if self._page is None:
            self.launch()
        html = self.navigate(url)
        if wait_stable:
            return self.wait_dom_stable(
                self._page, debounce_ms=debounce_ms, timeout_s=timeout_s
            )
        return html

    def navigate(self, url: str) -> str:
        """Navigate to URL enforcing route firewall + fail-closed challenge check."""
        self.enforce_route_url(url, "GET")
        if self._page is None:
            raise BrowserUnavailableError("No browser page attached or launched")

        def _do_nav() -> str:
            resp = self._page.goto(url, timeout=int(self.config.timeout_s * 1000))
            status = resp.status if resp is not None and hasattr(resp, "status") else 200
            headers = dict(resp.headers) if resp is not None and hasattr(resp, "headers") else {}
            html = self._page.content()
            self.check_challenge(url, status=status, headers=headers, body=html)
            return html

        return self.run_with_recovery(_do_nav)

    # ---- TargetClosedError 1-retry recovery wrapper ----

    def _recover_session(self) -> None:
        self.recovery_count += 1
        if self._recovery_hook is not None:
            new_page = self._recovery_hook()
            if new_page is not None:
                self._page = new_page
            return
        if self._context is not None and hasattr(self._context, "new_page"):
            self._page = self._context.new_page()
            return
        if playwright_available():
            self.close()
            self.launch()

    def run_with_recovery(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Execute ``fn`` with bounded recovery retries on ``TargetClosedError``."""
        attempts = 0
        max_retries = max(0, int(self.config.max_recovery_retries))
        while True:
            try:
                return fn(*args, **kwargs)
            except Exception as exc:
                if _is_target_closed_error(exc) and attempts < max_retries:
                    attempts += 1
                    self._recover_session()
                    continue
                raise

    # ---- Anti-hang stability debounce ----

    def wait_dom_stable(
        self,
        page: Any = None,
        *,
        debounce_ms: int | None = None,
        timeout_s: float | None = None,
        poll_interval_s: float = 0.05,
    ) -> str:
        """Poll sync page until DOM content stays unchanged for ``debounce_ms``.

        Runs ``check_challenge()`` on every tick so CAPTCHA gates fail closed immediately.
        """
        pg = page or self._page
        if pg is None:
            raise BrowserUnavailableError("No page provided to wait_dom_stable")

        debounce_s = (self.config.debounce_ms if debounce_ms is None else debounce_ms) / 1000.0
        limit_s = self.config.timeout_s if timeout_s is None else timeout_s
        deadline = time.monotonic() + limit_s

        last_digest: str | None = None
        last_html = ""
        stable_since = time.monotonic()

        while True:
            now = time.monotonic()
            html = pg.content()
            url = getattr(pg, "url", "") or ""
            self.check_challenge(url, status=200, headers={}, body=html)

            digest = hashlib.sha256(html.encode("utf-8", errors="ignore")).hexdigest()
            if digest != last_digest:
                last_digest = digest
                last_html = html
                stable_since = now
            elif (now - stable_since) >= debounce_s:
                return last_html

            if now >= deadline:
                raise TimeoutError(
                    f"DOM did not stabilize within {limit_s:.2f}s (debounce={debounce_s * 1000:.0f}ms)"
                )
            time.sleep(min(poll_interval_s, max(0.001, deadline - now)))

    async def wait_dom_stable_async(
        self,
        page: Any,
        *,
        debounce_ms: int | None = None,
        timeout_s: float | None = None,
        poll_interval_s: float = 0.05,
    ) -> str:
        """Async variant of ``wait_dom_stable`` for async Playwright / fake async pages."""
        debounce_s = (self.config.debounce_ms if debounce_ms is None else debounce_ms) / 1000.0
        limit_s = self.config.timeout_s if timeout_s is None else timeout_s
        deadline = time.monotonic() + limit_s

        last_digest: str | None = None
        last_html = ""
        stable_since = time.monotonic()

        while True:
            now = time.monotonic()
            res = page.content()
            html = await res if inspect.isawaitable(res) else res
            url = getattr(page, "url", "") or ""
            self.check_challenge(url, status=200, headers={}, body=html)

            digest = hashlib.sha256(html.encode("utf-8", errors="ignore")).hexdigest()
            if digest != last_digest:
                last_digest = digest
                last_html = html
                stable_since = now
            elif (now - stable_since) >= debounce_s:
                return last_html

            if now >= deadline:
                raise TimeoutError(
                    f"Async DOM did not stabilize within {limit_s:.2f}s"
                )
            await asyncio.sleep(min(poll_interval_s, max(0.001, deadline - now)))

    # ---- Bidirectional HTTP <-> Browser cookie handoff ----

    @staticmethod
    def _cookie_domain_matches(cookie_domain: str, target_host: str) -> bool:
        cd = (cookie_domain or "").strip().lower().lstrip(".")
        th = (target_host or "").strip().lower().strip("[]")
        if not cd or not th:
            return False
        return cd == th or th.endswith("." + cd)

    def escalate_from_http(
        self,
        cookie_jar: Any,
        target: str,
    ) -> list[dict[str, Any]]:
        """Export HTTP cookies into Playwright format (and add to attached context if present)."""
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = (parsed.hostname or target).lower()
        is_https = parsed.scheme.lower() == "https"
        self._last_target_host = host
        cookies_out: list[dict[str, Any]] = []

        if isinstance(cookie_jar, dict):
            for name, val in cookie_jar.items():
                cookies_out.append(
                    {
                        "name": str(name),
                        "value": str(val),
                        "domain": host,
                        "path": "/",
                        "secure": is_https,
                        "httpOnly": True,
                    }
                )
        elif hasattr(cookie_jar, "export_list") and callable(cookie_jar.export_list):
            for c in cookie_jar.export_list():
                dom = str(c.get("domain") or host)
                if not self._cookie_domain_matches(dom, host):
                    raise BrowserPolicyBlockedError(
                        f"Cross-domain cookie {c.get('name')!r} for {dom!r} rejected for target {host!r}"
                    )
                cookies_out.append(
                    {
                        "name": str(c.get("name", "")),
                        "value": str(c.get("value", "")),
                        "domain": dom,
                        "path": str(c.get("path") or "/"),
                        "secure": True if is_https else bool(c.get("secure", False)),
                        "httpOnly": bool(c.get("httpOnly", c.get("http_only", True))),
                    }
                )
        elif hasattr(cookie_jar, "export_cookies") and callable(cookie_jar.export_cookies):
            for c in cookie_jar.export_cookies(target):
                item = dict(c)
                dom = str(item.get("domain") or host)
                if not self._cookie_domain_matches(dom, host):
                    raise BrowserPolicyBlockedError(
                        f"Cross-domain cookie {item.get('name')!r} for {dom!r} rejected for target {host!r}"
                    )
                item["domain"] = dom
                if is_https:
                    item["secure"] = True
                if "httpOnly" not in item and "http_only" not in item:
                    item["httpOnly"] = True
                else:
                    item["httpOnly"] = bool(item.get("httpOnly", item.get("http_only", True)))
                cookies_out.append(item)
        elif hasattr(cookie_jar, "get_dict") and callable(cookie_jar.get_dict):
            for name, val in cookie_jar.get_dict(host).items():
                cookies_out.append(
                    {
                        "name": str(name),
                        "value": str(val),
                        "domain": host,
                        "path": "/",
                        "secure": is_https,
                        "httpOnly": True,
                    }
                )
        elif hasattr(cookie_jar, "__iter__"):
            for c in cookie_jar:
                if isinstance(c, dict) and "name" in c and "value" in c:
                    dom = str(c.get("domain") or host)
                    if not self._cookie_domain_matches(dom, host):
                        raise BrowserPolicyBlockedError(
                            f"Cross-domain cookie {c.get('name')!r} for {dom!r} rejected for target {host!r}"
                        )
                    cookies_out.append(
                        {
                            "name": str(c["name"]),
                            "value": str(c["value"]),
                            "domain": dom,
                            "path": str(c.get("path") or "/"),
                            "secure": True if is_https else bool(c.get("secure", False)),
                            "httpOnly": bool(c.get("httpOnly", c.get("http_only", True))),
                        }
                    )
                elif hasattr(c, "name") and hasattr(c, "value"):
                    dom = str(getattr(c, "domain", None) or host)
                    if not self._cookie_domain_matches(dom, host):
                        raise BrowserPolicyBlockedError(
                            f"Cross-domain cookie {c.name!r} for {dom!r} rejected for target {host!r}"
                        )
                    cookies_out.append(
                        {
                            "name": str(c.name),
                            "value": str(c.value),
                            "domain": dom,
                            "path": str(getattr(c, "path", None) or "/"),
                            "secure": True if is_https else bool(getattr(c, "secure", False)),
                            "httpOnly": bool(getattr(c, "httpOnly", getattr(c, "http_only", True))),
                        }
                    )

        for c in cookies_out:
            _register_secret(self.scrubber, c["value"])

        if self._context is not None and cookies_out and hasattr(self._context, "add_cookies"):
            self._context.add_cookies(cookies_out)

        return cookies_out

    def handoff_to_http(
        self,
        browser_cookies: Iterable[dict[str, Any]] | None = None,
        user_agent: str | None = None,
        cookie_jar: Any = None,
        scrubber: Any = None,
        *,
        target: str | None = None,
    ) -> dict[str, Any]:
        """Hand off browser cookies back to HTTP cookie_jar, taint-registering ALL secrets.

        If ``browser_cookies`` is None, reads live cookies from the attached Playwright context.
        If ``user_agent`` is None, reads ``navigator.userAgent`` from the attached page.
        """
        active_scrubber = scrubber or self.scrubber
        if browser_cookies is None:
            if self._context is not None and hasattr(self._context, "cookies"):
                browser_cookies = self._context.cookies()
            else:
                browser_cookies = []
        if user_agent is None:
            if self._page is not None and hasattr(self._page, "evaluate"):
                try:
                    user_agent = str(self._page.evaluate("() => navigator.userAgent") or "")
                except Exception:
                    user_agent = ""
            else:
                user_agent = ""

        target_host: str | None = None
        is_https = False
        if target:
            parsed = urlparse(target if "://" in target else f"http://{target}")
            target_host = (parsed.hostname or target).lower()
            is_https = parsed.scheme.lower() == "https"
        elif getattr(self, "_last_target_host", None):
            target_host = self._last_target_host

        cookie_list = list(browser_cookies)
        imported = 0
        normalized: list[dict[str, Any]] = []
        for c in cookie_list:
            name = str(c.get("name", ""))
            value = str(c.get("value", ""))
            if not name:
                continue
            dom = str(c.get("domain", "") or "")
            if target_host and dom and not self._cookie_domain_matches(dom, target_host):
                raise BrowserPolicyBlockedError(
                    f"Cross-domain cookie {name!r} for {dom!r} rejected for target {target_host!r}"
                )
            # Taint-register every cookie value in SecretScrubber
            _register_secret(active_scrubber, value)
            entry: dict[str, Any] = {
                "name": name,
                "value": value,
                "domain": dom or (target_host or ""),
                "path": str(c.get("path", "/")),
                "secure": True if is_https else bool(c.get("secure", False)),
                "httpOnly": bool(c.get("httpOnly", c.get("http_only", True))),
            }
            exp_raw = c.get("expires")
            if isinstance(exp_raw, (int, float)) and exp_raw > 0:
                entry["expires"] = float(exp_raw)
            normalized.append(entry)

        if hasattr(cookie_jar, "import_list") and callable(cookie_jar.import_list):
            cookie_jar.import_list(normalized)
            imported = len(normalized)
        else:
            for c in normalized:
                name = c["name"]
                value = c["value"]
                if isinstance(cookie_jar, dict):
                    cookie_jar[name] = value
                elif hasattr(cookie_jar, "set_cookie") and callable(cookie_jar.set_cookie):
                    try:
                        cookie_jar.set_cookie(
                            name=name,
                            value=value,
                            domain=c["domain"],
                            path=c["path"],
                            secure=c["secure"],
                            http_only=c["httpOnly"],
                        )
                    except TypeError:
                        cookie_jar.set_cookie(name, value)
                elif hasattr(cookie_jar, "set") and callable(cookie_jar.set):
                    cookie_jar.set(name, value)
                imported += 1

        return {"cookies_imported": imported, "user_agent": user_agent}

    # ---- Clean DOM extraction reusing core/parsers.py ----

    def _get_html(self, page_or_html: Any) -> str:
        if isinstance(page_or_html, str):
            return page_or_html
        if page_or_html is None:
            page_or_html = self._page
        if page_or_html is None:
            raise BrowserUnavailableError("No HTML or page available")
        return page_or_html.content()

    def extract_markdown(self, page_or_html: Any = None) -> str:
        return DomExtractor.html_to_markdown(self._get_html(page_or_html))

    def extract_tables(
        self,
        page_or_html: Any = None,
        selector: str | None = None,
    ) -> list[dict[str, Any]]:
        return DomExtractor.extract_tables(self._get_html(page_or_html), selector=selector)

    def extract_forms(self, page_or_html: Any = None) -> list[dict[str, Any]]:
        return DomExtractor.extract_forms(self._get_html(page_or_html))

    def close(self) -> None:
        for obj_name in ("_page", "_context", "_browser"):
            obj = getattr(self, obj_name, None)
            if obj is not None and hasattr(obj, "close"):
                try:
                    obj.close()
                except Exception:
                    pass
            setattr(self, obj_name, None)
        if self._playwright is not None and hasattr(self._playwright, "stop"):
            try:
                self._playwright.stop()
            except Exception:
                pass
            self._playwright = None
        if self._job is not None:
            self._job.close()
            self._job = None
