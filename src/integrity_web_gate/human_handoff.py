"""Compliant Human-in-the-Loop Session Handoff & PathJail-Protected SessionStore.

100% Python 3.11+ stdlib only.

STRICT COMPLIANCE BOUNDARY:
- NEVER solves, clicks through, computes, or bypasses any CAPTCHA, anti-bot gate,
  or proof-of-work challenge.
- Strictly supports legitimate human-in-the-loop pause/resume: when a challenge
  or login gate is encountered in interactive mode, control is handed to the human
  operator via `on_human_handoff` callback so the human can sign in or complete
  verification themselves and export their authenticated session cookies.
- ALWAYS fails closed (`ChallengeBlockedError` / `AuthRejectedError`) whenever
  `interactive=False` or `on_human_handoff is None` or the human declines or a
  challenge still remains on re-check.
"""
from __future__ import annotations

import datetime as _dt
import inspect
import ipaddress
import json
import os
import secrets
import time
import urllib.parse
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .security import (
    ChallengeBlockedError,
    ChallengeDetector,
    PathJail,
    SecretScrubber,
    SecurityPolicyError,
)
from .transport import AuthRejectedError, CookieJar, HttpResponse

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utc_iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, tz=_dt.UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _parse_utc_iso(iso_str: str) -> float:
    cleaned = iso_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = _dt.datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.UTC)
    return dt.timestamp()


def _chmod_0600_best_effort(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _derive_origin_slug(origin: str) -> str:
    parsed = urllib.parse.urlsplit(origin)
    host = parsed.hostname or origin
    port = parsed.port
    raw = f"{host}_{port}" if port else host
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in raw).strip("._-")
    return cleaned or "session"


def _extract_host(url_or_origin: str) -> str:
    parsed = urllib.parse.urlsplit(str(url_or_origin or "").strip())
    host = parsed.hostname
    if not host and "://" not in str(url_or_origin or ""):
        host = urllib.parse.urlsplit(f"https://{str(url_or_origin or '').strip()}").hostname
    return (host or "").strip().lower().rstrip(".")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _validate_cookie_domains(
    cookies: list[dict[str, Any]] | None, target_host: str
) -> None:
    if not cookies:
        return
    if not target_host:
        raise SecurityPolicyError("Cannot import cookies without a valid target host")
    target_is_ip = _is_ip_literal(target_host)
    for item in cookies:
        if not isinstance(item, dict):
            continue
        raw_dom = str(item.get("domain") or "").strip().lower()
        if not raw_dom:
            continue
        dom = raw_dom.lstrip(".").rstrip(".")
        if not dom or any(ch.isspace() for ch in dom):
            raise SecurityPolicyError(
                f"Invalid cookie domain {raw_dom!r} for target host {target_host!r}"
            )
        if dom == target_host:
            continue
        if not target_is_ip and "." in dom and target_host.endswith("." + dom):
            continue
        raise SecurityPolicyError(
            f"Cross-domain cookie blocked: domain={raw_dom!r} for target host={target_host!r}"
        )


# ---------------------------------------------------------------------------
# SessionRecord & SessionStore
# ---------------------------------------------------------------------------


@dataclass
class SessionRecord:
    """Stored authenticated session with redacted __repr__ (zero secret leaks)."""

    origin: str
    cookies: list[dict[str, Any]]
    user_agent: str
    saved_at_utc: str
    expires_at_utc: str

    def is_expired(self, *, now: float | None = None) -> bool:
        cur = time.time() if now is None else float(now)
        try:
            exp_ts = _parse_utc_iso(self.expires_at_utc)
        except Exception:
            return True
        return cur >= exp_ts

    def __repr__(self) -> str:
        return (
            f"SessionRecord(origin={self.origin!r}, "
            f"cookie_count={len(self.cookies)}, "
            f"saved_at_utc={self.saved_at_utc!r}, "
            f"expires_at_utc={self.expires_at_utc!r})"
        )


class SessionStore:
    """PathJail-protected JSON session store with 0o600 permissions and TTL expiry."""

    def __init__(
        self,
        root_dir: Path | str,
        *,
        scrubber: SecretScrubber | None = None,
    ) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._scrubber = scrubber

    def __repr__(self) -> str:
        return f"SessionStore(root_dir={str(self.root_dir)!r})"

    def _session_path(self, key: str) -> Path:
        safe_slug = PathJail.validate_ip_or_slug(key)
        return PathJail.safe_join(self.root_dir, f"{safe_slug}.json")

    def _taint_cookies(self, cookies: list[dict[str, Any]]) -> None:
        if self._scrubber is None:
            return
        for item in cookies:
            val = item.get("value")
            if isinstance(val, str) and val:
                self._scrubber.register(val)

    def save(
        self,
        key: str,
        *,
        origin: str,
        cookies: list[dict[str, Any]],
        user_agent: str = "",
        ttl_s: float = 3600.0,
        now: float | None = None,
    ) -> Path:
        """Persist an authenticated session atomically with 0o600 permissions and TTL."""
        if ttl_s <= 0:
            raise ValueError("ttl_s must be > 0")
        target_path = self._session_path(key)
        cur = time.time() if now is None else float(now)
        exp = cur + float(ttl_s)

        normalized_cookies: list[dict[str, Any]] = []
        for c in cookies:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name", ""))
            value = str(c.get("value", ""))
            domain = str(c.get("domain", ""))
            if not name or not domain:
                continue
            normalized_cookies.append(
                {
                    "name": name,
                    "value": value,
                    "domain": domain,
                    "path": str(c.get("path", "/") or "/"),
                    "secure": bool(c.get("secure", False)),
                    "httpOnly": bool(c.get("httpOnly", c.get("http_only", False))),
                    "expires": c.get("expires", -1),
                }
            )

        self._taint_cookies(normalized_cookies)

        payload = {
            "origin": str(origin),
            "cookies": normalized_cookies,
            "user_agent": str(user_agent),
            "saved_at_utc": _utc_iso(cur),
            "expires_at_utc": _utc_iso(exp),
        }

        tmp_name = f".{target_path.name}.{secrets.token_hex(6)}.tmp"
        tmp_path = PathJail.safe_join(self.root_dir, tmp_name)
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        _chmod_0600_best_effort(tmp_path)
        os.replace(tmp_path, target_path)
        _chmod_0600_best_effort(target_path)
        return target_path

    def load(self, key: str, *, now: float | None = None) -> SessionRecord | None:
        """Load a session by key; returns None if missing or expired."""
        target_path = self._session_path(key)
        if not target_path.exists():
            return None
        try:
            raw = json.loads(target_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict):
            return None

        cookies = raw.get("cookies")
        if not isinstance(cookies, list):
            cookies = []

        record = SessionRecord(
            origin=str(raw.get("origin", "")),
            cookies=[c for c in cookies if isinstance(c, dict)],
            user_agent=str(raw.get("user_agent", "")),
            saved_at_utc=str(raw.get("saved_at_utc", "")),
            expires_at_utc=str(raw.get("expires_at_utc", "")),
        )
        if record.is_expired(now=now):
            return None
        self._taint_cookies(record.cookies)
        return record

    def delete(self, key: str) -> bool:
        target_path = self._session_path(key)
        if target_path.exists():
            target_path.unlink()
            return True
        return False

    def list_keys(self) -> list[str]:
        if not self.root_dir.exists():
            return []
        return sorted(
            p.stem for p in self.root_dir.iterdir() if p.is_file() and p.suffix == ".json"
        )


# ---------------------------------------------------------------------------
# HandoffOutcome & HumanHandoffCoordinator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HandoffOutcome:
    """Result of a human-in-the-loop handoff attempt."""

    resumed: bool
    reason: str
    cookies_imported: int = 0


def _extract_recheck_fields(
    res: Any, fallback_url: str
) -> tuple[int | None, dict[str, str], str, str]:
    if isinstance(res, HttpResponse):
        return res.status, res.headers, res.text, res.url
    if isinstance(res, tuple) and len(res) >= 3:
        status, headers, body = res[0], res[1], res[2]
        url = res[3] if len(res) >= 4 else fallback_url
        return status, dict(headers or {}), str(body or ""), str(url)
    raise TypeError(
        "recheck callable must return HttpResponse or (status, headers, body[, url])"
    )


class HumanHandoffCoordinator:
    """Compliant human-in-the-loop pause/resume coordinator (strictly fail-closed)."""

    def __init__(
        self,
        *,
        interactive: bool = False,
        on_human_handoff: Callable[[str, str, Any], bool] | None = None,
        session_store: SessionStore | None = None,
        scrubber: SecretScrubber | None = None,
        default_ttl_s: float = 3600.0,
    ) -> None:
        self.interactive = bool(interactive)
        self.on_human_handoff = on_human_handoff
        self.session_store = session_store
        self.scrubber = scrubber
        self.default_ttl_s = float(default_ttl_s)

    def __repr__(self) -> str:
        return (
            f"HumanHandoffCoordinator(interactive={self.interactive!r}, "
            f"has_callback={self.on_human_handoff is not None!r}, "
            f"has_store={self.session_store is not None!r})"
        )

    def _import_and_taint(
        self,
        cookie_jar: CookieJar | None,
        exported_cookies: list[dict[str, Any]] | None,
    ) -> int:
        imported = 0
        if self.scrubber is not None and cookie_jar is not None:
            cookie_jar.attach_scrubber(self.scrubber)

        if exported_cookies:
            for item in exported_cookies:
                val = item.get("value")
                if self.scrubber is not None and isinstance(val, str) and val:
                    self.scrubber.register(val)
            if cookie_jar is not None:
                cookie_jar.import_list(exported_cookies)
            imported = len(exported_cookies)
        elif cookie_jar is not None:
            # Ensure any cookies added directly to cookie_jar by callback are tainted
            current = cookie_jar.export_list()
            for item in current:
                val = item.get("value")
                if self.scrubber is not None and isinstance(val, str) and val:
                    self.scrubber.register(val)
            imported = len(current)

        return imported

    def _maybe_save_session(
        self,
        *,
        session_key: str | None,
        origin: str | None,
        url: str,
        cookie_jar: CookieJar | None,
        exported_cookies: list[dict[str, Any]] | None,
        user_agent: str,
        ttl_s: float | None,
    ) -> None:
        if self.session_store is None:
            return
        eff_origin = origin
        if not eff_origin:
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme and parsed.netloc:
                eff_origin = f"{parsed.scheme}://{parsed.netloc}"
            else:
                eff_origin = url
        eff_key = session_key or _derive_origin_slug(eff_origin)
        cookies_to_save = (
            cookie_jar.export_list()
            if cookie_jar is not None
            else list(exported_cookies or [])
        )
        self.session_store.save(
            eff_key,
            origin=eff_origin,
            cookies=cookies_to_save,
            user_agent=user_agent,
            ttl_s=float(ttl_s if ttl_s is not None else self.default_ttl_s),
        )

    def try_restore_session(
        self,
        key: str,
        cookie_jar: CookieJar,
        *,
        target_url: str | None = None,
        origin: str | None = None,
        now: float | None = None,
    ) -> HandoffOutcome:
        """Restore a non-expired session from SessionStore into CookieJar (tainted)."""
        if self.session_store is None:
            return HandoffOutcome(resumed=False, reason="no-session-store", cookies_imported=0)
        record = self.session_store.load(key, now=now)
        if record is None:
            return HandoffOutcome(resumed=False, reason="session-missing-or-expired", cookies_imported=0)
        record_host = _extract_host(record.origin)
        if not record_host:
            raise SecurityPolicyError("Stored session has invalid or empty origin")
        if target_url is not None or origin is not None:
            target_host = _extract_host(origin or target_url or "")
            if not target_host or record_host != target_host:
                raise SecurityPolicyError(
                    f"Stored session origin host {record_host!r} does not match target host {target_host!r}"
                )
            _validate_cookie_domains(record.cookies, target_host)
        else:
            _validate_cookie_domains(record.cookies, record_host)
        count = self._import_and_taint(cookie_jar, record.cookies)
        return HandoffOutcome(resumed=True, reason="session-restored", cookies_imported=count)

    def handle(
        self,
        exc: ChallengeBlockedError | AuthRejectedError,
        *,
        url: str,
        reason: str | None = None,
        cookie_jar: CookieJar | None = None,
        context: dict[str, Any] | None = None,
        recheck: Callable[[], Any] | None = None,
        allow_unchecked_resume: bool = False,
        session_key: str | None = None,
        origin: str | None = None,
        user_agent: str = "",
        ttl_s: float | None = None,
    ) -> HandoffOutcome:
        """Synchronously coordinate human-in-the-loop handoff, or fail closed."""
        if not self.interactive or self.on_human_handoff is None:
            raise exc

        eff_reason = reason or str(exc) or type(exc).__name__
        handoff_ctx: dict[str, Any] = dict(context or {})
        if cookie_jar is not None:
            handoff_ctx.setdefault("cookie_jar", cookie_jar)
        handoff_ctx.setdefault("cookies", [])

        completed = bool(self.on_human_handoff(url, eff_reason, handoff_ctx))
        if not completed:
            raise exc

        target_host = _extract_host(origin or url)
        exported = handoff_ctx.get("cookies")
        exported_list = exported if isinstance(exported, list) and exported else None
        if exported_list:
            _validate_cookie_domains(exported_list, target_host)
        elif cookie_jar is not None:
            _validate_cookie_domains(cookie_jar.export_list(), target_host)
        imported = self._import_and_taint(cookie_jar, exported_list)

        if recheck is not None:
            recheck_res = recheck()
            status, headers, body, chk_url = _extract_recheck_fields(recheck_res, url)
            ChallengeDetector.assert_no_challenge(status, headers, body, url=chk_url)
            if isinstance(exc, AuthRejectedError) and status in (401, 403):
                raise AuthRejectedError(
                    f"Authentication still rejected after human handoff (HTTP {status})"
                )
        elif not allow_unchecked_resume:
            raise type(exc)(
                "Post-handoff recheck callable is required unless allow_unchecked_resume=True"
            ) from exc

        self._maybe_save_session(
            session_key=session_key,
            origin=origin,
            url=url,
            cookie_jar=cookie_jar,
            exported_cookies=exported_list,
            user_agent=str(handoff_ctx.get("user_agent", user_agent)),
            ttl_s=ttl_s,
        )
        return HandoffOutcome(
            resumed=True,
            reason="human-handoff-verified",
            cookies_imported=imported,
        )

    async def handle_async(
        self,
        exc: ChallengeBlockedError | AuthRejectedError,
        *,
        url: str,
        reason: str | None = None,
        cookie_jar: CookieJar | None = None,
        context: dict[str, Any] | None = None,
        recheck: Callable[[], Any | Awaitable[Any]] | None = None,
        allow_unchecked_resume: bool = False,
        session_key: str | None = None,
        origin: str | None = None,
        user_agent: str = "",
        ttl_s: float | None = None,
    ) -> HandoffOutcome:
        """Asynchronously coordinate human-in-the-loop handoff, or fail closed."""
        if not self.interactive or self.on_human_handoff is None:
            raise exc

        eff_reason = reason or str(exc) or type(exc).__name__
        handoff_ctx: dict[str, Any] = dict(context or {})
        if cookie_jar is not None:
            handoff_ctx.setdefault("cookie_jar", cookie_jar)
        handoff_ctx.setdefault("cookies", [])

        cb_result = self.on_human_handoff(url, eff_reason, handoff_ctx)
        if inspect.isawaitable(cb_result):
            cb_result = await cb_result
        if not bool(cb_result):
            raise exc

        target_host = _extract_host(origin or url)
        exported = handoff_ctx.get("cookies")
        exported_list = exported if isinstance(exported, list) and exported else None
        if exported_list:
            _validate_cookie_domains(exported_list, target_host)
        elif cookie_jar is not None:
            _validate_cookie_domains(cookie_jar.export_list(), target_host)
        imported = self._import_and_taint(cookie_jar, exported_list)

        if recheck is not None:
            recheck_res = recheck()
            if inspect.isawaitable(recheck_res):
                recheck_res = await recheck_res
            status, headers, body, chk_url = _extract_recheck_fields(recheck_res, url)
            ChallengeDetector.assert_no_challenge(status, headers, body, url=chk_url)
            if isinstance(exc, AuthRejectedError) and status in (401, 403):
                raise AuthRejectedError(
                    f"Authentication still rejected after human handoff (HTTP {status})"
                )
        elif not allow_unchecked_resume:
            raise type(exc)(
                "Post-handoff recheck callable is required unless allow_unchecked_resume=True"
            ) from exc

        self._maybe_save_session(
            session_key=session_key,
            origin=origin,
            url=url,
            cookie_jar=cookie_jar,
            exported_cookies=exported_list,
            user_agent=str(handoff_ctx.get("user_agent", user_agent)),
            ttl_s=ttl_s,
        )
        return HandoffOutcome(
            resumed=True,
            reason="human-handoff-verified",
            cookies_imported=imported,
        )
