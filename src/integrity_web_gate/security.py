"""Day-0 security policy engine for the Universal Web Driver.

100% Python 3.11+ stdlib only. Implements:
- Fail-closed SSRF / CIDR / DNS-pinning / redirect / CRLF / header firewall (`NetworkPolicy`, `PinnedTarget`)
- Taint-tracked secret redaction (`SecretScrubber`)
- Fail-closed CAPTCHA / anti-bot gate with zero bypass (`ChallengeDetector`)
- Canonical path traversal & Win32 reserved-name jail (`PathJail`)
- Portable per-device mutex lock (`DeviceLock`) & brute-force circuit breaker (`LockoutBreaker`)
- Owner GO verifier (`GoVerifier`)
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SecurityPolicyError(RuntimeError):
    """Base exception for security policy violations."""


class SSRFBlockedError(SecurityPolicyError):
    """Raised when a target host, IP, port, scheme, or redirect violates NetworkPolicy."""


class ChallengeBlockedError(SecurityPolicyError):
    """Raised when a CAPTCHA or anti-bot challenge is detected (fail-closed, zero bypass)."""


class LockoutBlockedError(SecurityPolicyError):
    """Raised when a DeviceLock cannot be acquired or LockoutBreaker blocks auth retries."""


class PathJailError(SecurityPolicyError):
    """Raised when a filesystem path or slug escapes the jail or uses unsafe names."""


class GoRequiredError(SecurityPolicyError):
    """Raised when a mutating operation lacks a verified Owner GO token."""


# ---------------------------------------------------------------------------
# Default patterns & constants
# ---------------------------------------------------------------------------

DEFAULT_ACTION_DENY: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:^|[/._-])("
        r"reboot|reset|restart|save|apply|factory|upgrade|firmware|tftp|"
        r"delete|del|clear|default|write|cgi_login|logout|log_out|logoff|"
        r"vct|statsport|smartwizard|refresh|restore|config_save"
        r")(?:$|[/?._-])",
        re.I,
    ),
    re.compile(r"(?:set_|_set(?![a-z])|setvtype|pvidset)", re.I),
)

DEFAULT_SECRET_DENY: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:^|[/._-])("
        r"cgi_snmp|cgi_pass|passwd|password|snmp|radius|"
        r"privkey|private_key|shadow|credentials|secret"
        r")(?:$|[/?._-])",
        re.I,
    ),
)

DEFAULT_FOLLOW_DENY: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:javascript|data|vbscript|file|chrome|about|ftp|gopher):", re.I),
    re.compile(
        r"(?:^|[/._-])(logout|log_out|logoff|cgi_login|reboot|reset|factory)(?:$|[/?._-])",
        re.I,
    ),
)

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CTRL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_METHOD_RE = re.compile(r"^[A-Z]{2,16}$")

_WIN32_RESERVED: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_SENSITIVE_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

_SENSITIVE_OBJ_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "set_cookies",
        "gambit",
        "private_key",
        "x-api-key",
        "x-auth-token",
        "pinkpanther_ecryp",
        "pelican_ecryp",
    }
)
_SENSITIVE_OBJ_KEY_RE = re.compile(
    r"(?:^|[_-])(?:pass(?:wd|word)?|secret|token|api_?key|cookie|set_?cookies?|"
    r"gambit|community|csrf|xsrf|auth(?:orization)?|private_?key|"
    r"pinkpanther_ecryp|pelican_ecryp)(?:$|[_-])",
    re.I,
)

# ---------------------------------------------------------------------------
# Static ReDoS Validator (100% stdlib regex AST check)
# ---------------------------------------------------------------------------

MAX_REGEX_SCAN_CHARS = 512 * 1024  # 512 KiB scan slice cap


def validate_safe_regex(pattern: str, *, max_len: int = 512) -> re.Pattern[str]:
    """Compile and statically reject ReDoS-prone nested/ambiguous quantifier regexes."""
    if not isinstance(pattern, str):
        raise ValueError("Regex pattern must be a string")
    if len(pattern) > max_len:
        raise ValueError(f"Regex pattern too long ({len(pattern)} > {max_len} chars)")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regex syntax: {exc}") from exc

    try:
        parsed = re._parser.parse(pattern)  # type: ignore[attr-defined]
    except Exception:
        return compiled

    max_rep_const = getattr(re._parser, "MAXREPEAT", 4294967295)  # type: ignore[attr-defined]
    op_max_repeat = getattr(re._parser, "MAX_REPEAT", None)  # type: ignore[attr-defined]
    op_min_repeat = getattr(re._parser, "MIN_REPEAT", None)  # type: ignore[attr-defined]
    op_subpattern = getattr(re._parser, "SUBPATTERN", None)  # type: ignore[attr-defined]
    op_branch = getattr(re._parser, "BRANCH", None)  # type: ignore[attr-defined]
    op_assert = getattr(re._parser, "ASSERT", None)  # type: ignore[attr-defined]
    op_assert_not = getattr(re._parser, "ASSERT_NOT", None)  # type: ignore[attr-defined]
    op_groupref = getattr(re._parser, "GROUPREF", None)  # type: ignore[attr-defined]
    op_any = getattr(re._parser, "ANY", None)  # type: ignore[attr-defined]
    op_in = getattr(re._parser, "IN", None)  # type: ignore[attr-defined]
    op_literal = getattr(re._parser, "LITERAL", None)  # type: ignore[attr-defined]

    def _branch_has_wildcard_or_overlap(branches: Any) -> bool:
        if len(branches) < 2:
            return False
        seen_literals: set[int] = set()
        wildcard_count = 0
        for br in branches:
            if not br:
                return True
            first_op, first_av = br[0]
            if first_op in (op_any, op_in, op_max_repeat, op_min_repeat):
                wildcard_count += 1
            elif first_op == op_literal:
                if first_av in seen_literals:
                    return True
                seen_literals.add(first_av)
        return wildcard_count >= 2 or (wildcard_count >= 1 and bool(seen_literals))

    def _walk(nodes: Any, in_repeat: bool) -> None:
        for op, av in nodes:
            if op in (op_max_repeat, op_min_repeat):
                min_r, max_r, sub = av
                is_multi = (max_r == max_rep_const) or (max_r > 1)
                if is_multi and in_repeat:
                    raise ValueError(
                        f"Unsafe nested/ambiguous quantifier in regex (ReDoS risk): {pattern!r}"
                    )
                _walk(sub, in_repeat or is_multi)
            elif op == op_subpattern:
                _walk(av[3], in_repeat)
            elif op == op_branch:
                branches = av[1]
                if in_repeat and _branch_has_wildcard_or_overlap(branches):
                    raise ValueError(
                        f"Unsafe overlapping alternation inside quantifier (ReDoS risk): {pattern!r}"
                    )
                for br in branches:
                    _walk(br, in_repeat)
            elif op in (op_assert, op_assert_not):
                _walk(av[1], in_repeat)
            elif op == op_groupref and in_repeat:
                raise ValueError(
                    f"Unsafe backreference inside quantifier (ReDoS risk): {pattern!r}"
                )

    _walk(parsed, False)
    return compiled


# ---------------------------------------------------------------------------
# NetworkPolicy & PinnedTarget
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PinnedTarget:
    """Resolved and policy-validated network endpoint pinned to a single IP."""

    host: str
    ip: str
    port: int
    scheme: str
    origin: str

    @property
    def host_header(self) -> str:
        host_fmt = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        default_port = 443 if self.scheme == "https" else 80
        return host_fmt if self.port == default_port else f"{host_fmt}:{self.port}"


def _format_origin(scheme: str, host: str, port: int) -> str:
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port}"


def _compile_patterns(items: Iterable[str | re.Pattern[str]]) -> tuple[re.Pattern[str], ...]:
    out: list[re.Pattern[str]] = []
    for item in items:
        if isinstance(item, re.Pattern):
            out.append(item)
        elif isinstance(item, str):
            out.append(re.compile(item, re.I))
        else:
            raise TypeError(f"Expected str or re.Pattern, got {type(item).__name__}")
    return tuple(out)


_NAT64_WK_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")


@dataclass
class NetworkPolicy:
    """Fail-closed SSRF, DNS-pinning, redirect, CRLF, and path/header firewall."""

    allowed_cidrs: tuple[str, ...] = ()
    allow_loopback: bool = False
    allow_private: bool = False
    blocked_ports: frozenset[int] = frozenset({8765, 8775})
    allow_scheme_downgrade: bool = False
    max_redirects: int = 5
    action_deny: tuple[re.Pattern[str], ...] = DEFAULT_ACTION_DENY
    secret_deny: tuple[re.Pattern[str], ...] = DEFAULT_SECRET_DENY
    follow_deny: tuple[re.Pattern[str], ...] = DEFAULT_FOLLOW_DENY

    def __post_init__(self) -> None:
        self.allowed_cidrs = tuple(str(c) for c in self.allowed_cidrs)
        self.blocked_ports = frozenset(int(p) for p in self.blocked_ports)
        self.action_deny = _compile_patterns(self.action_deny)
        self.secret_deny = _compile_patterns(self.secret_deny)
        self.follow_deny = _compile_patterns(self.follow_deny)
        self._networks = tuple(
            ipaddress.ip_network(cidr, strict=False) for cidr in self.allowed_cidrs
        )

    def _validate_ip_and_port(
        self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int
    ) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        if not isinstance(port, int) or port < 1 or port > 65535:
            raise SSRFBlockedError(f"Invalid port: {port!r}")
        if port in self.blocked_ports:
            raise SSRFBlockedError(f"Port {port} is explicitly blocked by NetworkPolicy")

        # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
        # and recursively validate IPv6 transition addresses (6to4, Teredo, NAT64)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            else:
                if ip_obj.sixtofour is not None:
                    self._validate_ip_and_port(ip_obj.sixtofour, port)
                if ip_obj.teredo is not None:
                    teredo_server, teredo_client = ip_obj.teredo
                    self._validate_ip_and_port(teredo_server, port)
                    self._validate_ip_and_port(teredo_client, port)
                if ip_obj in _NAT64_WK_NET or ip_obj in _NAT64_LOCAL_NET:
                    embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
                    self._validate_ip_and_port(embedded_v4, port)

        # Always hard-deny unspecified, multicast, link-local (cloud metadata 169.254.0.0/16), reserved
        if ip_obj.is_unspecified:
            raise SSRFBlockedError(f"Unspecified IP blocked: {ip_obj}")
        if ip_obj.is_multicast:
            raise SSRFBlockedError(f"Multicast IP blocked: {ip_obj}")
        if ip_obj.is_link_local:
            raise SSRFBlockedError(f"Link-local/metadata IP blocked: {ip_obj}")
        if ip_obj.is_reserved:
            raise SSRFBlockedError(f"Reserved IP blocked: {ip_obj}")

        # Loopback requires explicit allow_loopback=True regardless of allowed_cidrs
        if ip_obj.is_loopback:
            if not self.allow_loopback:
                raise SSRFBlockedError(f"Loopback IP blocked: {ip_obj}")
            if self._networks and not any(ip_obj in net for net in self._networks):
                raise SSRFBlockedError(f"Loopback IP {ip_obj} not in allowed_cidrs")
            return ip_obj

        # If explicit allowed_cidrs are configured, target IP MUST match one of them
        if self._networks:
            if not any(ip_obj in net for net in self._networks):
                raise SSRFBlockedError(f"IP {ip_obj} is outside allowed_cidrs")
            return ip_obj

        # No explicit CIDR list: private IPs require allow_private=True
        if ip_obj.is_private and not self.allow_private:
            raise SSRFBlockedError(f"Private IP blocked: {ip_obj}")

        return ip_obj

    def resolve_and_pin(
        self, url_or_host: str, port: int | None = None, scheme: str = "http"
    ) -> PinnedTarget:
        """Resolve DNS once, validate all returned IPs and port, and return a PinnedTarget."""
        if not isinstance(url_or_host, str) or not url_or_host:
            raise SSRFBlockedError("Empty host or URL")
        if _CTRL_OR_SPACE_RE.search(url_or_host):
            raise SSRFBlockedError("Control characters or whitespace in host/URL")

        resolved_scheme = (scheme or "http").lower()
        resolved_port = port
        hostname = ""

        if "://" in url_or_host:
            parsed = urllib.parse.urlsplit(url_or_host)
            resolved_scheme = parsed.scheme.lower()
            if resolved_scheme not in ("http", "https"):
                raise SSRFBlockedError(f"Blocked URL scheme: {resolved_scheme!r}")
            if parsed.username is not None or parsed.password is not None:
                raise SSRFBlockedError("Userinfo credentials in URL are blocked")
            if not parsed.hostname:
                raise SSRFBlockedError("Missing hostname in URL")
            hostname = parsed.hostname
            try:
                url_port = parsed.port
            except ValueError as exc:
                raise SSRFBlockedError(f"Invalid port in URL: {exc}") from None
            if url_port is not None:
                resolved_port = url_port
        else:
            if resolved_scheme not in ("http", "https"):
                raise SSRFBlockedError(f"Blocked scheme: {resolved_scheme!r}")
            raw_host = url_or_host
            if "/" in raw_host or "\\" in raw_host or "@" in raw_host or "?" in raw_host:
                raise SSRFBlockedError(f"Invalid characters in host: {raw_host!r}")
            if raw_host.startswith("["):
                end_bracket = raw_host.find("]")
                if end_bracket < 0:
                    raise SSRFBlockedError(f"Malformed IPv6 host: {raw_host!r}")
                hostname = raw_host[1:end_bracket]
                rest = raw_host[end_bracket + 1 :]
                if rest.startswith(":"):
                    try:
                        resolved_port = int(rest[1:])
                    except ValueError:
                        raise SSRFBlockedError(f"Invalid port in host: {raw_host!r}") from None
                elif rest:
                    raise SSRFBlockedError(f"Malformed host suffix: {raw_host!r}")
            elif raw_host.count(":") == 1:
                h_part, p_part = raw_host.rsplit(":", 1)
                hostname = h_part
                try:
                    resolved_port = int(p_part)
                except ValueError:
                    raise SSRFBlockedError(f"Invalid port in host: {raw_host!r}") from None
            else:
                hostname = raw_host

        if not hostname or _CTRL_OR_SPACE_RE.search(hostname):
            raise SSRFBlockedError("Invalid or empty hostname")

        if resolved_port is None:
            resolved_port = 443 if resolved_scheme == "https" else 80

        # Direct IP literal check (no DNS lookup required)
        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            valid_ip = self._validate_ip_and_port(literal_ip, resolved_port)
            return PinnedTarget(
                host=hostname,
                ip=str(valid_ip),
                port=resolved_port,
                scheme=resolved_scheme,
                origin=_format_origin(resolved_scheme, hostname, resolved_port),
            )

        # Single DNS resolution; validate ALL returned records to defeat dual-record rebinding
        try:
            infos = socket.getaddrinfo(hostname, resolved_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SSRFBlockedError(
                f"DNS resolution failed for {hostname!r}: {type(exc).__name__}"
            ) from None

        if not infos:
            raise SSRFBlockedError(f"DNS returned no addresses for {hostname!r}")

        validated_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for _family, _socktype, _proto, _canonname, sockaddr in infos:
            addr_str = sockaddr[0]
            # Strip IPv6 scope id if present
            if "%" in addr_str:
                addr_str = addr_str.split("%", 1)[0]
            ip_obj = ipaddress.ip_address(addr_str)
            validated_ips.append(self._validate_ip_and_port(ip_obj, resolved_port))

        # Prefer IPv4 if present for deterministic socket dialing, otherwise first validated IP
        chosen = next(
            (ip for ip in validated_ips if isinstance(ip, ipaddress.IPv4Address)),
            validated_ips[0],
        )
        return PinnedTarget(
            host=hostname,
            ip=str(chosen),
            port=resolved_port,
            scheme=resolved_scheme,
            origin=_format_origin(resolved_scheme, hostname, resolved_port),
        )

    def validate_redirect(
        self, source: PinnedTarget, location: str, *, base_path: str = "/"
    ) -> tuple[PinnedTarget, str]:
        """Validate redirect Location: enforce same-origin, block https->http downgrade, preserve ?query."""
        if not isinstance(location, str) or not location.strip():
            raise SSRFBlockedError("Empty redirect Location")
        if _CTRL_CHAR_RE.search(location):
            raise SSRFBlockedError("Control characters in redirect Location")
        loc = location.strip()
        if " " in loc or "\t" in loc:
            raise SSRFBlockedError("Whitespace in redirect Location")

        for pat in self.follow_deny:
            if pat.search(loc):
                raise SSRFBlockedError(f"Redirect target blocked by follow_deny: {loc!r}")

        if loc.startswith("\\") or loc.startswith("/\\"):
            raise SSRFBlockedError("Backslash redirect confusion blocked")

        base_clean = base_path if base_path.startswith("/") else "/" + base_path
        joined = urllib.parse.urljoin(f"{source.origin}{base_clean}", loc)
        parsed = urllib.parse.urlsplit(joined)

        new_scheme = parsed.scheme.lower()
        if new_scheme not in ("http", "https"):
            raise SSRFBlockedError(f"Blocked redirect scheme: {new_scheme!r}")
        if parsed.username is not None or parsed.password is not None:
            raise SSRFBlockedError("Userinfo in redirect Location is blocked")

        # Scheme downgrade check (HTTPS -> HTTP)
        if source.scheme == "https" and new_scheme == "http" and not self.allow_scheme_downgrade:
            raise SSRFBlockedError("HTTPS-to-HTTP scheme downgrade blocked on redirect")

        new_host = (parsed.hostname or "").lower()
        if new_host != source.host.lower():
            raise SSRFBlockedError(
                f"Cross-origin redirect blocked: {source.host!r} -> {new_host!r}"
            )

        try:
            new_port = parsed.port if parsed.port is not None else (443 if new_scheme == "https" else 80)
        except ValueError:
            raise SSRFBlockedError("Invalid port in redirect Location") from None

        if new_port in self.blocked_ports:
            raise SSRFBlockedError(f"Redirect port {new_port} is blocked")

        if new_port != source.port:
            # Allow standard HTTP:80 -> HTTPS:443 upgrade on the SAME pinned IP
            if not (source.scheme == "http" and new_scheme == "https" and source.port == 80 and new_port == 443):
                raise SSRFBlockedError(
                    f"Cross-origin port redirect blocked: {source.port} -> {new_port}"
                )

        # Preserve query string!
        path = parsed.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        if parsed.query:
            path = f"{path}?{parsed.query}"

        if _CTRL_OR_SPACE_RE.search(path):
            raise SSRFBlockedError("Invalid control characters or whitespace in redirect path")

        decoded_path = urllib.parse.unquote(path)
        for pat in self.follow_deny:
            if pat.search(path) or pat.search(decoded_path):
                raise SSRFBlockedError(f"Resolved redirect path blocked by follow_deny: {path!r}")

        new_target = PinnedTarget(
            host=source.host,
            ip=source.ip,
            port=new_port,
            scheme=new_scheme,
            origin=_format_origin(new_scheme, source.host, new_port),
        )
        return new_target, path

    def check_request_path(
        self, method: str, path: str, *, allow_action: bool = False
    ) -> None:
        """Validate HTTP method and request path against CRLF, ACTION_DENY (on GET), and SECRET_DENY."""
        if not isinstance(method, str) or not _METHOD_RE.fullmatch(method.upper()):
            raise SecurityPolicyError(f"Invalid HTTP method: {method!r}")
        if not isinstance(path, str) or not path:
            raise SecurityPolicyError("Empty request path")
        if _CTRL_OR_SPACE_RE.search(path):
            raise SecurityPolicyError("Control character or whitespace in request path (CRLF blocked)")

        path_only = path.split("?", 1)[0]
        decoded_path = urllib.parse.unquote(path_only)
        decoded_full = urllib.parse.unquote(path)

        for pat in self.secret_deny:
            if pat.search(path_only) or pat.search(decoded_path):
                raise SecurityPolicyError(f"Request path blocked by secret_deny: {path_only!r}")

        if method.upper() in ("GET", "HEAD", "OPTIONS") and not allow_action:
            for pat in self.action_deny:
                if pat.search(path_only) or pat.search(decoded_path) or pat.search(decoded_full):
                    raise SecurityPolicyError(
                        f"GET request blocked by action_deny (pass allow_action=True if intended): {path_only!r}"
                    )

    def validate_header(self, name: str, value: str) -> None:
        """Strictly validate HTTP header name and value (blocks CRLF, NUL, and control chars)."""
        if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
            raise SecurityPolicyError(f"Invalid HTTP header name: {name!r}")
        if not isinstance(value, str):
            raise SecurityPolicyError(f"Header value for {name!r} must be str")
        if _CTRL_CHAR_RE.search(value):
            raise SecurityPolicyError(
                f"Control character / CRLF / NUL blocked in header {name!r}"
            )


# ---------------------------------------------------------------------------
# SecretScrubber
# ---------------------------------------------------------------------------

_AUTH_HEADER_RE = re.compile(r"(?i)((?:Proxy-)?Authorization\s*:\s*)([^\r\n]+)")
_COOKIE_HEADER_RE = re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)")
_API_KEY_HEADER_RE = re.compile(
    r"(?i)(X-(?:API-Key|Auth-Token|Session-Token|CSRF-Token|XSRF-Token)\s*:\s*)([^\r\n]+)"
)
_GAMBIT_RE = re.compile(r"(?i)(Gambit=)([0-9A-Za-z._~+/=-]{8,})")
_PARAM_SECRET_RE = re.compile(
    r"(?i)((?:^|[?&;])(?:token|key|passwd|password|secret|auth|session|sid|"
    r"api_key|apikey|access_token|refresh_token|pinkpanther_ecryp|pelican_ecryp)=)"
    r"([^&\s'\"#;]+)"
)
_URL_HEX_TOKEN_RE = re.compile(
    r"(?i)((?:https?://[^\s'\"<>]*|[?&][^=\s'\"<>]+=|/[^\s'\"<>?]*)[/=?&])"
    r"([0-9a-f]{32,})(?=[&/\s'\"<>#;]|$)"
)

_AUTH_HEADER_B_RE = re.compile(rb"(?i)((?:Proxy-)?Authorization\s*:\s*)([^\r\n\x00]+)")
_COOKIE_HEADER_B_RE = re.compile(rb"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n\x00]+)")
_API_KEY_HEADER_B_RE = re.compile(
    rb"(?i)(X-(?:API-Key|Auth-Token|Session-Token|CSRF-Token|XSRF-Token)\s*:\s*)([^\r\n\x00]+)"
)
_GAMBIT_B_RE = re.compile(rb"(?i)(Gambit=)([0-9A-Za-z._~+/=-]{8,})")
_PARAM_SECRET_B_RE = re.compile(
    rb"(?i)((?:^|[?&;\s\x00])(?:token|key|passwd|password|secret|auth|session|sid|"
    rb"api_key|apikey|access_token|refresh_token|pinkpanther_ecryp|pelican_ecryp)=)"
    rb"([^&\s'\"#;\x00\r\n]+)"
)


class SecretScrubber:
    """Taint-tracked secret redactor for logs, telemetry, cassettes, headers, and exceptions."""

    REDACTED = "<REDACTED>"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._variants: set[str] = set()
        self._byte_variants: set[bytes] = set()
        self._pct_variants: dict[str, re.Pattern[str]] = {}
        self._pct_byte_variants: dict[bytes, re.Pattern[bytes]] = {}

    def register(self, secret: str) -> None:
        """Register raw, single/double URL-encoded, and Base64 forms of a secret (if len >= 4)."""
        if not isinstance(secret, str) or len(secret) < 4:
            return
        q1 = urllib.parse.quote(secret, safe="")
        qp1 = urllib.parse.quote_plus(secret)
        q2 = urllib.parse.quote(q1, safe="")
        qp2 = urllib.parse.quote_plus(qp1)
        variants = {secret, q1, qp1, q2, qp2}
        try:
            b64_utf8 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            variants.add(b64_utf8)
        except Exception:
            pass
        try:
            b64_l1 = base64.b64encode(secret.encode("latin-1")).decode("ascii")
            variants.add(b64_l1)
        except Exception:
            pass

        with self._lock:
            for v in variants:
                if len(v) >= 4:
                    self._variants.add(v)
                    if "%" in v:
                        self._pct_variants[v] = re.compile(re.escape(v), re.IGNORECASE)
                    try:
                        vb = v.encode("utf-8")
                        self._byte_variants.add(vb)
                        if b"%" in vb:
                            self._pct_byte_variants[vb] = re.compile(re.escape(vb), re.IGNORECASE)
                    except Exception:
                        pass

    def scrub_text(self, text: str) -> str:
        """Redact registered secrets, auth/cookie headers, Gambit tokens, secret params, and 32+ hex URL tokens."""
        if not isinstance(text, str) or not text:
            return text

        out = text
        with self._lock:
            ordered = sorted(self._variants, key=len, reverse=True)
            pct_ordered = [
                self._pct_variants[k]
                for k in sorted(self._pct_variants, key=len, reverse=True)
            ]
        for v in ordered:
            if v in out:
                out = out.replace(v, self.REDACTED)
        if "%" in out:
            for rx in pct_ordered:
                out = rx.sub(self.REDACTED, out)

        out = _AUTH_HEADER_RE.sub(r"\1" + self.REDACTED, out)
        out = _COOKIE_HEADER_RE.sub(r"\1" + self.REDACTED, out)
        out = _API_KEY_HEADER_RE.sub(r"\1" + self.REDACTED, out)
        out = _GAMBIT_RE.sub(r"\1" + self.REDACTED, out)
        out = _PARAM_SECRET_RE.sub(r"\1" + self.REDACTED, out)
        out = _URL_HEX_TOKEN_RE.sub(r"\1" + self.REDACTED, out)
        return out

    def scrub_bytes(self, data: bytes) -> bytes:
        """Redact registered secret byte variants and secret patterns from raw byte payloads."""
        if not isinstance(data, (bytes, bytearray)) or not data:
            return bytes(data)
        out = bytes(data)
        with self._lock:
            ordered = sorted(self._byte_variants, key=len, reverse=True)
            pct_ordered = [
                self._pct_byte_variants[k]
                for k in sorted(self._pct_byte_variants, key=len, reverse=True)
            ]
        for v in ordered:
            if v in out:
                out = out.replace(v, b"<REDACTED>")
        if b"%" in out:
            for rx in pct_ordered:
                out = rx.sub(b"<REDACTED>", out)

        out = _AUTH_HEADER_B_RE.sub(rb"\1<REDACTED>", out)
        out = _COOKIE_HEADER_B_RE.sub(rb"\1<REDACTED>", out)
        out = _API_KEY_HEADER_B_RE.sub(rb"\1<REDACTED>", out)
        out = _GAMBIT_B_RE.sub(rb"\1<REDACTED>", out)
        out = _PARAM_SECRET_B_RE.sub(rb"\1<REDACTED>", out)
        return out

    def scrub_headers(self, headers: dict[str, Any] | list[Any]) -> dict[str, Any] | list[Any]:
        """Redact sensitive header values while scrubbing all other header values."""
        if isinstance(headers, dict):
            result: dict[str, Any] = {}
            for k, v in headers.items():
                k_str = str(k)
                if k_str.lower() in _SENSITIVE_HEADER_KEYS:
                    result[k_str] = self.REDACTED
                elif isinstance(v, list):
                    result[k_str] = [self.scrub_text(str(item)) for item in v]
                else:
                    result[k_str] = self.scrub_text(str(v))
            return result

        if isinstance(headers, list):
            out_list: list[Any] = []
            for item in headers:
                if isinstance(item, tuple) and len(item) == 2:
                    k_str = str(item[0])
                    if k_str.lower() in _SENSITIVE_HEADER_KEYS:
                        out_list.append((k_str, self.REDACTED))
                    else:
                        out_list.append((k_str, self.scrub_text(str(item[1]))))
                elif isinstance(item, str):
                    out_list.append(self.scrub_text(item))
                else:
                    out_list.append(self.scrub_obj(item))
            return out_list

        return self.scrub_obj(headers)

    def scrub_obj(self, obj: Any) -> Any:
        """Recursively scrub dicts, lists, tuples, sets, and strings."""
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, bytes):
            return self.scrub_bytes(obj)
        if isinstance(obj, dict):
            cleaned: dict[Any, Any] = {}
            for k, v in obj.items():
                k_low = str(k).lower()
                if (
                    k_low in _SENSITIVE_OBJ_KEYS
                    or k_low in _SENSITIVE_HEADER_KEYS
                    or _SENSITIVE_OBJ_KEY_RE.search(k_low)
                ):
                    cleaned[k] = self.REDACTED
                else:
                    cleaned[k] = self.scrub_obj(v)
            return cleaned
        if isinstance(obj, list):
            return [self.scrub_obj(x) for x in obj]
        if isinstance(obj, tuple):
            return tuple(self.scrub_obj(x) for x in obj)
        if isinstance(obj, set):
            return {self.scrub_obj(x) for x in obj}
        return obj


# ---------------------------------------------------------------------------
# ChallengeDetector (Fail-Closed, Zero Bypass)
# ---------------------------------------------------------------------------

_CHALLENGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cloudflare-turnstile",
        re.compile(
            r"challenges\.cloudflare\.com/turnstile|class=[\"'][^\"']*cf-turnstile|turnstile\.render\s*\(",
            re.I,
        ),
    ),
    (
        "recaptcha",
        re.compile(
            r"(?:google\.com|gstatic\.com|recaptcha\.net)/recaptcha|"
            r"class=[\"'][^\"']*g-recaptcha|grecaptcha\.execute\s*\(",
            re.I,
        ),
    ),
    (
        "hcaptcha",
        re.compile(
            r"(?:js\.)?hcaptcha\.com/1/api\.js|class=[\"'][^\"']*h-captcha|data-hcaptcha-",
            re.I,
        ),
    ),
    (
        "altcha",
        re.compile(r"<altcha-widget\b|altcha(?:\.min)?\.js|cdn\.jsdelivr\.net/npm/altcha", re.I),
    ),
    (
        "cloudflare-challenge",
        re.compile(
            r"/cdn-cgi/challenge-platform|_cf_chl_opt|cf-browser-verification|"
            r"Attention Required!\s*\|\s*Cloudflare",
            re.I,
        ),
    ),
    (
        "human-verification",
        re.compile(
            r"verify\s+you\s+are\s+(?:a\s+)?human|are\s+you\s+a\s+robot|"
            r"prove\s+you\s+are\s+human|checking\s+your\s+browser\s+before\s+accessing",
            re.I,
        ),
    ),
    (
        "unusual-traffic",
        re.compile(r"unusual\s+traffic\s+from\s+your\s+(?:computer|network)", re.I),
    ),
)


class ChallengeDetector:
    """Fail-closed CAPTCHA and anti-bot challenge detector. Zero bypass."""

    @classmethod
    def inspect(
        cls,
        status: int | None,
        headers: dict[str, str] | None,
        body: str | None,
        url: str = "",
    ) -> str | None:
        """Return a challenge reason string if a CAPTCHA/anti-bot gate is detected, else None."""
        hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        if "challenge" in hdrs.get("cf-mitigated", "").lower():
            return "cloudflare-cf-mitigated"

        if any(h in hdrs for h in ("x-datadome", "x-px-blocked", "x-captcha-required")):
            return "anti-bot-header"

        url_low = (url or "").lower()
        if "/cdn-cgi/challenge-platform" in url_low:
            return "cloudflare-challenge-url"

        sample = (body or "")[:262_144]
        for reason, pat in _CHALLENGE_PATTERNS:
            if pat.search(sample):
                return reason

        if (
            status in (403, 429, 503)
            and "cloudflare" in hdrs.get("server", "").lower()
            and re.search(r"<title>\s*Just a moment\.\.\.\s*</title>", sample, re.I)
        ):
            return "cloudflare-just-a-moment"

        return None

    @classmethod
    def assert_no_challenge(
        cls,
        status: int | None,
        headers: dict[str, str] | None,
        body: str | None,
        url: str = "",
    ) -> None:
        """Raise ChallengeBlockedError immediately if any challenge is detected."""
        reason = cls.inspect(status, headers, body, url=url)
        if reason is not None:
            raise ChallengeBlockedError(
                f"Anti-bot/CAPTCHA challenge detected ({reason}); fail-closed with zero bypass"
            )


# ---------------------------------------------------------------------------
# PathJail
# ---------------------------------------------------------------------------

_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_EXT_RE = re.compile(r"^\.[A-Za-z0-9]{1,10}$")


class PathJail:
    """Canonical path traversal, drive-letter, glob, and Win32 reserved-name jail."""

    @classmethod
    def _check_win32_reserved(cls, segment: str) -> None:
        base = segment.split(".", 1)[0].upper()
        if base in _WIN32_RESERVED:
            raise PathJailError(f"Win32 reserved device name blocked: {segment!r}")

    @classmethod
    def validate_ip_or_slug(cls, value: str) -> str:
        """Validate an IP address or safe filesystem slug (blocks traversal, globs, Win32 reserved names)."""
        if not isinstance(value, str) or not value:
            raise PathJailError("Empty IP or slug")
        if _CTRL_OR_SPACE_RE.search(value):
            raise PathJailError(f"Control chars or whitespace in slug: {value!r}")
        if any(ch in value for ch in ("/", "\\", "*", "?", "[", "]", "\x00")):
            raise PathJailError(f"Unsafe path/glob character in slug: {value!r}")

        # Accept literal IPv4 or IPv6 (IPv6 colons normalized to '_' for Windows filesystem safety)
        try:
            ip_obj = ipaddress.ip_address(value)
            return str(ip_obj) if isinstance(ip_obj, ipaddress.IPv4Address) else str(ip_obj).replace(":", "_")
        except ValueError:
            pass

        if ":" in value:
            raise PathJailError(f"Drive letter or colon blocked in slug: {value!r}")
        if ".." in value:
            raise PathJailError(f"Parent traversal blocked in slug: {value!r}")
        if value.endswith(".") or value.endswith(" "):
            raise PathJailError(f"Trailing dot/space blocked in slug: {value!r}")
        if not _SLUG_RE.fullmatch(value):
            raise PathJailError(f"Invalid slug format: {value!r}")

        cls._check_win32_reserved(value)
        return value

    @classmethod
    def safe_join(cls, root: Path | str, *parts: str) -> Path:
        """Join path parts under root with canonical resolve().is_relative_to() and Win32 safety checks."""
        root_path = Path(root).resolve()
        segments: list[str] = []
        for raw_part in parts:
            if not isinstance(raw_part, str) or not raw_part:
                raise PathJailError("Empty path segment")
            if _CTRL_CHAR_RE.search(raw_part):
                raise PathJailError(f"Control character in path segment: {raw_part!r}")
            if ":" in raw_part:
                raise PathJailError(f"Drive letter/colon blocked in path segment: {raw_part!r}")
            if raw_part.startswith(("/", "\\")):
                raise PathJailError(f"Absolute path segment blocked: {raw_part!r}")

            for seg in re.split(r"[/\\]", raw_part):
                if not seg or seg in (".", ".."):
                    raise PathJailError(f"Unsafe traversal segment blocked: {raw_part!r}")
                if seg.lower() in {".git", ".ssh", ".agents", ".cursor"}:
                    raise PathJailError(f"Protected control directory blocked in segment: {seg!r}")
                if seg.endswith(".") or seg.endswith(" "):
                    raise PathJailError(f"Trailing dot/space blocked in segment: {seg!r}")
                cls._check_win32_reserved(seg)
                segments.append(seg)

        candidate = root_path.joinpath(*segments).resolve()
        if not candidate.is_relative_to(root_path):
            raise PathJailError(f"Resolved path {candidate} escapes root {root_path}")
        return candidate

    @classmethod
    def safe_capture_filename(cls, rel_path: str) -> str:
        """Generate a collision-free, Win32-safe capture filename with SHA-256 disambiguation."""
        if not isinstance(rel_path, str):
            raise PathJailError("rel_path must be str")
        canonical = rel_path.lstrip("/") or "index"
        digest = hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest()[:10]

        path_only = canonical.split("?", 1)[0]
        ext = ""
        if "." in path_only.rsplit("/", 1)[-1]:
            stem_raw, dot, ext_raw = path_only.rpartition(".")
            cand_ext = "." + ext_raw
            if _SAFE_EXT_RE.fullmatch(cand_ext):
                ext = cand_ext.lower()
                path_stem = stem_raw
            else:
                path_stem = path_only
        else:
            path_stem = path_only

        safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", path_stem).strip("._-")
        safe_stem = re.sub(r"_+", "_", safe_stem)[:64] or "page"
        if safe_stem.split(".", 1)[0].upper() in _WIN32_RESERVED:
            safe_stem = f"f_{safe_stem}"
        return f"{safe_stem}__{digest}{ext}"


# ---------------------------------------------------------------------------
# DeviceLock & LockoutBreaker
# ---------------------------------------------------------------------------


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if sys.platform == "win32":
        try:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == STILL_ACTIVE
                return False
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class DeviceLock:
    """Portable per-device file-directory mutex with PID metadata and stale-lock recovery."""

    def __init__(
        self,
        target_key: str,
        lock_root: Path | str | None = None,
        *,
        timeout_s: float = 30.0,
        stale_after_s: float = 300.0,
        poll_interval_s: float = 0.05,
    ) -> None:
        self.target_slug = PathJail.validate_ip_or_slug(target_key)
        base = (
            Path(lock_root)
            if lock_root is not None
            else Path(tempfile.gettempdir()) / "integrity-web-gate-locks"
        )
        self.lock_root = base.resolve()
        self.lock_dir = PathJail.safe_join(self.lock_root, f"{self.target_slug}.lock")
        self.meta_file = self.lock_dir / "owner.json"
        self.timeout_s = max(0.0, float(timeout_s))
        self.stale_after_s = max(0.0, float(stale_after_s))
        self.poll_interval_s = max(0.005, float(poll_interval_s))
        self._acquired = False

    def _try_recover_stale(self) -> bool:
        now = time.time()
        is_stale = False
        try:
            if self.meta_file.exists():
                meta = json.loads(self.meta_file.read_text(encoding="utf-8"))
                acquired_at = float(meta.get("acquired_at", 0.0))
                pid = int(meta.get("pid", -1))
                host = str(meta.get("host", ""))
                if (now - acquired_at) >= self.stale_after_s:
                    is_stale = True
                elif host == socket.gethostname() and pid != os.getpid() and not _is_pid_alive(pid):
                    is_stale = True
            else:
                st = self.lock_dir.stat()
                if (now - st.st_mtime) >= max(5.0, min(self.stale_after_s, 30.0)):
                    is_stale = True
        except FileNotFoundError:
            return True
        except Exception:
            return False

        if not is_stale:
            return False

        stale_tmp = self.lock_root / f"{self.target_slug}.stale.{os.getpid()}.{time.monotonic_ns()}"
        try:
            os.replace(self.lock_dir, stale_tmp)
        except OSError:
            try:
                os.rename(self.lock_dir, stale_tmp)
            except OSError:
                return False
        shutil.rmtree(stale_tmp, ignore_errors=True)
        return True

    def acquire(self) -> "DeviceLock":
        self.lock_root.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_s
        while True:
            try:
                os.mkdir(self.lock_dir)
                meta = {
                    "pid": os.getpid(),
                    "host": socket.gethostname(),
                    "target": self.target_slug,
                    "acquired_at": time.time(),
                }
                self.meta_file.write_text(json.dumps(meta), encoding="utf-8")
                self._acquired = True
                return self
            except FileExistsError:
                if self._try_recover_stale():
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LockoutBlockedError(
                        f"DeviceLock timeout for {self.target_slug!r} after {self.timeout_s:.2f}s"
                    )
                time.sleep(min(self.poll_interval_s, remaining))

    def release(self) -> None:
        if not self._acquired:
            return
        self._acquired = False
        shutil.rmtree(self.lock_dir, ignore_errors=True)

    def __enter__(self) -> "DeviceLock":
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class LockoutBreaker:
    """Per-(target, account) authentication failure circuit breaker with cooldown."""

    def __init__(
        self,
        *,
        max_failures: int = 3,
        cooldown_s: float = 300.0,
        state_path: Path | str | None = None,
    ) -> None:
        if max_failures < 1:
            raise ValueError("max_failures must be >= 1")
        self.max_failures = int(max_failures)
        self.cooldown_s = max(0.0, float(cooldown_s))
        self.state_path = Path(state_path) if state_path is not None else None
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, Any]] = {}
        if self.state_path is not None and self.state_path.exists():
            self._load()

    @staticmethod
    def _key(target: str, account: str) -> str:
        return f"{target.strip().lower()}::{account.strip().lower() or 'default'}"

    def _load(self) -> None:
        assert self.state_path is not None
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._records = data
        except Exception:
            self._records = {}

    def _save(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(self.state_path.suffix + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(self._records, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def status(self, target: str, account: str = "default", *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else now
        k = self._key(target, account)
        with self._lock:
            rec = self._records.get(k)
            if not rec:
                return {"failures": 0, "blocked": False, "cooldown_remaining_s": 0.0}
            failures = int(rec.get("failures", 0))
            last_ts = float(rec.get("last_failure_ts", 0.0))
            elapsed = max(0.0, ts - last_ts)
            if failures >= self.max_failures and elapsed < self.cooldown_s:
                return {
                    "failures": failures,
                    "blocked": True,
                    "cooldown_remaining_s": round(self.cooldown_s - elapsed, 3),
                }
            if elapsed >= self.cooldown_s:
                return {"failures": 0, "blocked": False, "cooldown_remaining_s": 0.0}
            return {"failures": failures, "blocked": False, "cooldown_remaining_s": 0.0}

    def is_blocked(self, target: str, account: str = "default", *, now: float | None = None) -> bool:
        return bool(self.status(target, account, now=now)["blocked"])

    def check(self, target: str, account: str = "default", *, now: float | None = None) -> None:
        st = self.status(target, account, now=now)
        if st["blocked"]:
            raise LockoutBlockedError(
                f"LockoutBreaker blocked {target!r} (account={account!r}) after "
                f"{st['failures']} failures; cooldown {st['cooldown_remaining_s']}s remaining"
            )

    def record_failure(
        self, target: str, account: str = "default", reason: str = "", *, now: float | None = None
    ) -> int:
        ts = time.time() if now is None else now
        k = self._key(target, account)
        with self._lock:
            rec = self._records.get(k)
            if rec and (ts - float(rec.get("last_failure_ts", 0.0))) >= self.cooldown_s:
                failures = 1
            else:
                failures = int(rec.get("failures", 0)) + 1 if rec else 1
            self._records[k] = {
                "failures": failures,
                "last_failure_ts": ts,
                "last_reason": str(reason)[:160],
            }
            self._save()
            return failures

    def record_success(self, target: str, account: str = "default") -> None:
        k = self._key(target, account)
        with self._lock:
            if k in self._records:
                del self._records[k]
                self._save()


# ---------------------------------------------------------------------------
# GoVerifier
# ---------------------------------------------------------------------------

_STRUCTURED_GO_RE = re.compile(
    r"(?:EV#?\d+|#\d{3,}|GO[:\-_\s]+[A-Za-z0-9]|OWNER[-_\s]*GO)",
    re.I,
)
_GO_TARGET_TAG_RE = re.compile(r"(?i)\b(?:target|host|ip)\s*[:=]\s*([^\s,;]+)")
_GO_PLAN_SHA_TAG_RE = re.compile(r"(?i)\b(?:plan_sha256|plan|sha256|digest)\s*[:=]\s*([0-9a-f]{8,64})")
_GO_HMAC_TAG_RE = re.compile(r"(?i)\b(?:hmac|sig)\s*[:=]\s*([0-9a-f]{32,64})")


class GoVerifier:
    """Verifies structured Owner GO tokens or Integrity route GO environment bindings."""

    @staticmethod
    def sign(
        secret: str,
        *,
        target_host: str,
        plan_sha256: str = "",
        prefix: str = "GO-HMAC",
    ) -> str:
        """Create an HMAC-SHA256 bound Owner GO token that an LLM cannot forge without `secret`."""
        sec = str(secret or "").strip()
        if not sec:
            raise ValueError("HMAC secret must be non-empty")
        t_norm = str(target_host or "").strip().lower()
        p_norm = str(plan_sha256 or "").strip().lower()
        payload = f"{t_norm}|{p_norm}".encode("utf-8")
        digest = hmac.new(sec.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        parts = [prefix.strip() or "GO-HMAC"]
        if t_norm:
            parts.append(f"target={t_norm}")
        if p_norm:
            parts.append(f"plan_sha256={p_norm}")
        parts.append(f"hmac={digest}")
        return " ".join(parts)

    @staticmethod
    def _verify_hmac(
        text: str,
        *,
        secret: str,
        target_host: str | None,
        plan_sha256: str | None,
    ) -> None:
        m_sig = _GO_HMAC_TAG_RE.search(text)
        if not m_sig:
            raise GoRequiredError(
                "Owner GO HMAC signature required (missing hmac=<hex> tag while GO secret is configured)"
            )
        provided = m_sig.group(1).strip().lower()
        t_norm = str(target_host or "").strip().lower()
        p_norm = str(plan_sha256 or "").strip().lower()
        payload = f"{t_norm}|{p_norm}".encode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided, expected):
            raise GoRequiredError(
                "Owner GO HMAC signature verification failed (token not signed for target/plan)"
            )

    @staticmethod
    def _extract_bindings(
        text: str, env_map: dict[str, str]
    ) -> tuple[str | None, str | None]:
        m_target = _GO_TARGET_TAG_RE.search(text)
        m_plan = _GO_PLAN_SHA_TAG_RE.search(text)
        bound_target = (
            m_target.group(1).strip()
            if m_target
            else (str(env_map.get("INTEGRITY_ROUTE_GO_TARGET", "") or "").strip() or None)
        )
        bound_plan = (
            m_plan.group(1).strip().lower()
            if m_plan
            else (str(env_map.get("INTEGRITY_ROUTE_GO_PLAN_SHA256", "") or "").strip().lower() or None)
        )
        return bound_target, bound_plan

    @staticmethod
    def _enforce_bindings(
        *,
        bound_target: str | None,
        bound_plan_sha256: str | None,
        target_host: str | None,
        plan_sha256: str | None,
        strict_binding: bool,
    ) -> None:
        if target_host is not None:
            req_target = str(target_host).strip().lower()
            if bound_target is not None:
                if bound_target.lower() != req_target:
                    raise GoRequiredError(
                        f"Owner GO target binding mismatch: GO bound to {bound_target!r}, "
                        f"requested target {target_host!r}"
                    )
            elif strict_binding:
                raise GoRequiredError(
                    f"Strict Owner GO binding requires target={target_host!r} tag or "
                    "INTEGRITY_ROUTE_GO_TARGET"
                )

        if plan_sha256 is not None:
            req_sha = str(plan_sha256).strip().lower()
            if bound_plan_sha256 is not None:
                b_sha = bound_plan_sha256.lower()
                if b_sha != req_sha and not (len(b_sha) >= 8 and req_sha.startswith(b_sha)):
                    raise GoRequiredError(
                        f"Owner GO plan digest mismatch: GO bound to {bound_plan_sha256!r}, "
                        f"requested plan_sha256 {plan_sha256!r}"
                    )
            elif strict_binding:
                raise GoRequiredError(
                    f"Strict Owner GO binding requires plan_sha256={plan_sha256!r} tag or "
                    "INTEGRITY_ROUTE_GO_PLAN_SHA256"
                )

    @classmethod
    def verify(
        cls,
        owner_go: str | None,
        *,
        env: dict[str, str] | None = None,
        min_len: int = 12,
        target_host: str | None = None,
        plan_sha256: str | None = None,
        strict_binding: bool = False,
        require_env_go: bool = False,
        hmac_secret: str | None = None,
    ) -> dict[str, Any]:
        env_map = os.environ if env is None else env
        env_event = str(env_map.get("INTEGRITY_ROUTE_GO_EVENT", "") or "").strip()
        env_quote = str(env_map.get("INTEGRITY_ROUTE_GO_QUOTE", "") or "").strip()
        eff_secret = (
            str(hmac_secret).strip()
            if hmac_secret is not None
            else str(
                env_map.get("INTEGRITY_WEB_GATE_GO_SECRET")
                or env_map.get("INTEGRITY_GO_HMAC_KEY")
                or ""
            ).strip()
        )

        if owner_go is not None:
            token = str(owner_go).strip()
            if (
                len(token) >= min_len
                and len(set(token)) >= 4
                and not _CTRL_CHAR_RE.search(token)
                and _STRUCTURED_GO_RE.search(token)
            ):
                bound_target, bound_plan = cls._extract_bindings(token, env_map)
                cls._enforce_bindings(
                    bound_target=bound_target,
                    bound_plan_sha256=bound_plan,
                    target_host=target_host,
                    plan_sha256=plan_sha256,
                    strict_binding=strict_binding,
                )
                if eff_secret:
                    cls._verify_hmac(
                        token,
                        secret=eff_secret,
                        target_host=target_host,
                        plan_sha256=plan_sha256,
                    )
                elif require_env_go:
                    if not (
                        env_event
                        and len(env_quote) >= min_len
                        and (
                            hmac.compare_digest(token, env_quote)
                            or hmac.compare_digest(token, env_event)
                        )
                    ):
                        raise GoRequiredError(
                            "Locked-down GO mode (require_env_go=True) requires either "
                            "HMAC-signed owner_go (INTEGRITY_WEB_GATE_GO_SECRET) or exact "
                            "match with host-injected INTEGRITY_ROUTE_GO_QUOTE/EVENT"
                        )
                return {
                    "verified": True,
                    "source": "owner_go_hmac" if eff_secret else "owner_go",
                    "event": env_event or None,
                    "quote": token[:200],
                    "bound_target": bound_target,
                    "bound_plan_sha256": bound_plan,
                }
            raise GoRequiredError(
                "Invalid owner_go token: must be a structured GO reference "
                f"(e.g. 'EV#<id> ...' or 'GO-...') of at least {min_len} chars"
            )

        if (
            env_event
            and len(env_quote) >= min_len
            and len(set(env_quote)) >= 4
            and not _CTRL_CHAR_RE.search(env_event)
            and not _CTRL_CHAR_RE.search(env_quote)
        ):
            bound_target, bound_plan = cls._extract_bindings(env_quote, env_map)
            cls._enforce_bindings(
                bound_target=bound_target,
                bound_plan_sha256=bound_plan,
                target_host=target_host,
                plan_sha256=plan_sha256,
                strict_binding=strict_binding,
            )
            if eff_secret:
                cls._verify_hmac(
                    env_quote,
                    secret=eff_secret,
                    target_host=target_host,
                    plan_sha256=plan_sha256,
                )
            return {
                "verified": True,
                "source": "integrity_env",
                "event": env_event,
                "quote": env_quote[:200],
                "bound_target": bound_target,
                "bound_plan_sha256": bound_plan,
            }

        raise GoRequiredError(
            "Verified Owner GO required (provide structured owner_go or "
            "INTEGRITY_ROUTE_GO_EVENT + INTEGRITY_ROUTE_GO_QUOTE)"
        )
