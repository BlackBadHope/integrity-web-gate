"""Pluggable authentication strategies for the Universal Web Driver.

100% Python 3.11+ stdlib only. Enforces:
- Single-attempt invariant (never retries rejected credentials)
- Immediate in-memory secret drop and `SecretScrubber` registration
- Optional `LockoutBreaker` circuit-breaker integration
- Hardened RSA PKCS#1 v1.5 + strict DER bounds + optional SPKI SHA-256 pinning
- RFC 7616 Digest Auth (MD5 & SHA-256), Basic, Bearer, Form+CSRF,
  D-Link DES-1210 RSA/Gambit, RomPager Cookie+Basic, and DES-1228 Form auth
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from .parsers import DomExtractor
from .security import (
    MAX_REGEX_SCAN_CHARS,
    LockoutBreaker,
    PinnedTarget,
    SecretScrubber,
    SecurityPolicyError,
    validate_safe_regex,
)
from .transport import AuthRejectedError, TransportError, _der_read_tlv

# ---------------------------------------------------------------------------
# Hardened ASN.1 DER RSA SPKI & PKCS#1 v1.5 Encryption (100% stdlib)
# ---------------------------------------------------------------------------

_MIN_RSA_BITS = 1024
_MIN_RSA_EXPONENT = 65537


def parse_rsa_spki(pub_b64: str) -> tuple[int, int, str]:
    """Parse base64 DER SubjectPublicKeyInfo (or bare PKCS#1 RSAPublicKey).

    Returns `(n, e, spki_sha256_hex)`.
    Strictly rejects BER indefinite lengths, truncated DER, tiny moduli (<1024 bits),
    even moduli, and weak exponents (`e < 65537` or even `e`, blocking `e=1` plaintext leaks).
    """
    if not isinstance(pub_b64, str) or not pub_b64.strip():
        raise TransportError("Empty RSA public key")
    cleaned = "".join(pub_b64.split())
    try:
        der = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TransportError(f"Invalid base64 RSA public key: {exc}") from None

    if len(der) < 16:
        raise TransportError("Truncated RSA public key DER")

    spki_sha256 = hashlib.sha256(der).hexdigest()

    tag, seq_start, seq_end, top_next = _der_read_tlv(der, 0)
    if tag != 0x30 or top_next != len(der):
        raise TransportError("Invalid RSA DER outer SEQUENCE")

    t1, v1_start, v1_end, nxt = _der_read_tlv(der, seq_start)
    if t1 == 0x02:
        # Bare PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }
        nb = der[v1_start:v1_end]
        t2, v2_start, v2_end, end_pos = _der_read_tlv(der, nxt)
        if t2 != 0x02 or end_pos != seq_end:
            raise TransportError("Malformed bare RSAPublicKey DER")
        eb = der[v2_start:v2_end]
    elif t1 == 0x30:
        # SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier SEQUENCE, BIT STRING }
        t2, bs_start, bs_end, end_pos = _der_read_tlv(der, nxt)
        if t2 != 0x03 or end_pos != seq_end or bs_end <= bs_start + 1:
            raise TransportError("Malformed SubjectPublicKeyInfo BIT STRING")
        if der[bs_start] != 0x00:
            raise TransportError("Non-zero unused bits in SPKI BIT STRING")
        inner = der[bs_start + 1 : bs_end]
        r_tag, r_start, r_end, r_next = _der_read_tlv(inner, 0)
        if r_tag != 0x30 or r_next != len(inner):
            raise TransportError("Malformed inner RSAPublicKey SEQUENCE")
        nt, ns, ne, n_next = _der_read_tlv(inner, r_start)
        et, es, ee, e_next = _der_read_tlv(inner, n_next)
        if nt != 0x02 or et != 0x02 or e_next != r_end:
            raise TransportError("Malformed RSA modulus/exponent INTEGERs")
        nb = inner[ns:ne]
        eb = inner[es:ee]
    else:
        raise TransportError(f"Unexpected ASN.1 tag in RSA key: 0x{t1:02x}")

    if not nb or not eb or (nb[0] & 0x80) or (eb[0] & 0x80):
        raise TransportError("Invalid or negative ASN.1 INTEGER in RSA key")

    n = int.from_bytes(nb, "big")
    e = int.from_bytes(eb, "big")

    if n.bit_length() < _MIN_RSA_BITS:
        raise SecurityPolicyError(
            f"Refusing weak RSA modulus ({n.bit_length()} bits < {_MIN_RSA_BITS})"
        )
    if (n & 1) == 0:
        raise SecurityPolicyError("Refusing even RSA modulus")
    if e < _MIN_RSA_EXPONENT or (e & 1) == 0:
        raise SecurityPolicyError(
            f"Refusing weak/degenerate RSA exponent e={e} (must be odd >= {_MIN_RSA_EXPONENT})"
        )

    return n, e, spki_sha256


def rsa_pkcs1_v15_encrypt_b64(
    pub_b64: str,
    message: str,
    *,
    expected_spki_sha256: str | None = None,
) -> tuple[str, str]:
    """Encrypt message with hardened RSA PKCS#1 v1.5 and optional SPKI SHA-256 pin check."""
    n, e, spki_sha256 = parse_rsa_spki(pub_b64)
    if expected_spki_sha256:
        exp_norm = expected_spki_sha256.lower().replace(":", "").strip()
        if not hmac.compare_digest(spki_sha256, exp_norm):
            raise SecurityPolicyError(
                f"RSA SPKI SHA-256 pin mismatch: expected {exp_norm[:12]}..., got {spki_sha256[:12]}..."
            )

    k = (n.bit_length() + 7) // 8
    m = message.encode("utf-8")
    if len(m) > k - 11:
        m = b""
        raise ValueError("Message too long for RSA PKCS#1 v1.5 key size")

    ps = bytearray()
    ps_len = k - 3 - len(m)
    while len(ps) < ps_len:
        ps.extend(x for x in os.urandom(k) if x != 0)
    em = b"\x00\x02" + bytes(ps[:ps_len]) + b"\x00" + m
    c = pow(int.from_bytes(em, "big"), e, n)
    # Immediately drop plaintext & padded buffers
    m = b""
    em = b""
    ps.clear()
    return base64.b64encode(c.to_bytes(k, "big")).decode("ascii"), spki_sha256


# ---------------------------------------------------------------------------
# AuthContext & Base AuthStrategy
# ---------------------------------------------------------------------------


@dataclass
class AuthContext:
    """Mutable authentication session context (never stores raw passwords)."""

    strategy: str
    authenticated: bool = False
    username: str = ""
    session_state: dict[str, Any] = field(default_factory=dict)
    attempts: int = 0
    spki_sha256: str | None = None


class AuthStrategy(ABC):
    """Abstract base class for single-attempt, secret-scrubbed auth strategies."""

    name: str = "base"

    @staticmethod
    def _scrubber(transport: Any) -> SecretScrubber | None:
        return getattr(transport, "scrubber", None)

    @classmethod
    def _register_secrets(cls, transport: Any, *values: str | None) -> None:
        scrubber = cls._scrubber(transport)
        if scrubber is None:
            return
        for val in values:
            if isinstance(val, str) and len(val) >= 4:
                scrubber.register(val)

    @staticmethod
    def _lockout_breaker(transport: Any, config: dict[str, Any] | None) -> LockoutBreaker | None:
        if config and isinstance(config.get("lockout_breaker"), LockoutBreaker):
            return config["lockout_breaker"]
        lb = getattr(transport, "lockout_breaker", None)
        return lb if isinstance(lb, LockoutBreaker) else None

    @classmethod
    def _pre_auth_check(
        cls, transport: Any, target: PinnedTarget, creds: dict[str, Any], config: dict[str, Any] | None
    ) -> tuple[LockoutBreaker | None, str]:
        account = str(creds.get("username") or creds.get("user") or "default")
        cls._register_secrets(
            transport,
            creds.get("password"),
            creds.get("token"),
            creds.get("secret"),
            creds.get("api_key"),
        )
        lb = cls._lockout_breaker(transport, config)
        if lb is not None:
            lb.check(target.origin, account)
        return lb, account

    @classmethod
    def _warn_cleartext_if_http(cls, transport: Any, target: PinnedTarget) -> None:
        if (target.scheme or "").lower() != "http":
            return
        msg = f"Sending {cls.name} credentials over cleartext HTTP to {target.origin}"
        warnings_list = getattr(transport, "warnings", None)
        if isinstance(warnings_list, list):
            warnings_list.append({"code": "CLEARTEXT_CREDENTIALS", "message": msg})
        telemetry = getattr(transport, "telemetry", None)
        if telemetry is not None and hasattr(telemetry, "log_warning"):
            telemetry.log_warning(
                "CLEARTEXT_CREDENTIALS",
                msg,
                profile=getattr(transport, "profile_name", "generic"),
            )

    @abstractmethod
    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute at most ONE authentication attempt. Raises AuthRejectedError on rejection."""

    @abstractmethod
    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        """Close the authenticated session and drop any residual auth headers/tokens."""


# ---------------------------------------------------------------------------
# 1. NoAuth
# ---------------------------------------------------------------------------


class NoAuth(AuthStrategy):
    name = "none"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {"authenticated": True, "strategy": self.name}

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# 2. BasicAuth
# ---------------------------------------------------------------------------


class BasicAuth(AuthStrategy):
    name = "basic"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = config or {}
        lb, account = self._pre_auth_check(transport, target, creds, cfg)
        self._warn_cleartext_if_http(transport, target)
        user = str(creds.get("username") or creds.get("user") or "")
        password = str(creds.get("password") or "")
        charset = str(cfg.get("charset") or "utf-8")
        token = base64.b64encode(f"{user}:{password}".encode(charset)).decode("ascii")
        self._register_secrets(transport, password, token)
        password = ""  # drop secret immediately

        transport.extra_headers["Authorization"] = f"Basic {token}"
        token = ""  # drop token reference

        verify_path = cfg.get("verify_path")
        if verify_path:
            resp = transport.get(verify_path, allow_action=bool(cfg.get("allow_action", False)))
            if resp.status in (401, 403):
                transport.extra_headers.pop("Authorization", None)
                if lb is not None:
                    lb.record_failure(target.origin, account, f"HTTP {resp.status}")
                raise AuthRejectedError(f"Basic auth rejected (HTTP {resp.status})")
            if resp.status not in (200, 204, 301, 302):
                raise TransportError(f"Unexpected Basic verify HTTP {resp.status}")

        if lb is not None:
            lb.record_success(target.origin, account)
        return {"authenticated": True, "strategy": self.name, "username": user}

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        transport.extra_headers.pop("Authorization", None)
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# 3. DigestAuth (RFC 7616 MD5 & SHA-256)
# ---------------------------------------------------------------------------

_DIGEST_KV_RE = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^,\s]+))')
_DIGEST_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ALLOWED_DIGEST_QOPS = frozenset({"auth", "auth-int"})


def _escape_digest_quoted(val: str) -> str:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):
        raise TransportError("Control character forbidden in Digest header parameter")
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _parse_digest_challenge(header_val: str) -> dict[str, str]:
    raw = header_val.strip()
    if raw.lower().startswith("digest "):
        raw = raw[7:]
    out: dict[str, str] = {}
    for m in _DIGEST_KV_RE.finditer(raw):
        if m.group(2) is not None:
            val = re.sub(r"\\(.)", r"\1", m.group(2))
        else:
            val = m.group(3)
        out[m.group(1).lower()] = val
    return out


def _digest_hash_bytes(algorithm: str, data: bytes) -> str:
    alg = algorithm.upper()
    if alg.startswith("SHA-256") or alg.startswith("SHA256"):
        return hashlib.sha256(data).hexdigest()
    if alg.startswith("MD5"):
        return hashlib.md5(data).hexdigest()
    raise TransportError(f"Unsupported Digest algorithm: {algorithm!r}")


def _digest_hash(algorithm: str, data: str) -> str:
    return _digest_hash_bytes(algorithm, data.encode("utf-8"))


def build_digest_authorization(
    *,
    username: str,
    password: str = "",
    method: str,
    uri: str,
    challenge: dict[str, str],
    nc: int = 1,
    cnonce: str | None = None,
    body: bytes = b"",
    ha1_override: str | None = None,
) -> str:
    """Compute an RFC 7616 Digest Authorization header value (MD5 & SHA-256, auth & auth-int)."""
    realm = challenge.get("realm", "")
    nonce = challenge.get("nonce", "")
    if not nonce:
        raise TransportError("Digest challenge missing nonce")
    opaque = challenge.get("opaque")
    algorithm = (challenge.get("algorithm") or "MD5").strip().upper()
    if not _DIGEST_TOKEN_RE.fullmatch(algorithm):
        raise TransportError(f"Invalid Digest algorithm token: {algorithm!r}")

    qop_raw = challenge.get("qop", "")
    qop_opts = [q.strip().lower() for q in qop_raw.split(",") if q.strip()]
    for q_opt in qop_opts:
        if not _DIGEST_TOKEN_RE.fullmatch(q_opt):
            raise TransportError(f"Invalid Digest qop token: {q_opt!r}")
    if "auth" in qop_opts:
        qop = "auth"
    elif "auth-int" in qop_opts:
        qop = "auth-int"
    elif qop_opts:
        raise TransportError(f"Unsupported Digest qop: {qop_opts!r}")
    else:
        qop = ""

    cn = cnonce or secrets.token_hex(12)
    nc_hex = f"{nc:08x}"

    if ha1_override is not None:
        ha1 = ha1_override
    else:
        ha1 = _digest_hash(algorithm, f"{username}:{realm}:{password}")
    if algorithm.endswith("-SESS"):
        ha1 = _digest_hash(algorithm, f"{ha1}:{nonce}:{cn}")

    if qop == "auth-int":
        body_hash = _digest_hash_bytes(algorithm, body or b"")
        ha2 = _digest_hash(algorithm, f"{method.upper()}:{uri}:{body_hash}")
    else:
        ha2 = _digest_hash(algorithm, f"{method.upper()}:{uri}")

    if qop:
        response = _digest_hash(algorithm, f"{ha1}:{nonce}:{nc_hex}:{cn}:{qop}:{ha2}")
    else:
        response = _digest_hash(algorithm, f"{ha1}:{nonce}:{ha2}")

    parts = [
        f'username="{_escape_digest_quoted(username)}"',
        f'realm="{_escape_digest_quoted(realm)}"',
        f'nonce="{_escape_digest_quoted(nonce)}"',
        f'uri="{_escape_digest_quoted(uri)}"',
        f"algorithm={algorithm}",
        f'response="{response}"',
    ]
    if opaque is not None:
        parts.append(f'opaque="{_escape_digest_quoted(opaque)}"')
    if qop:
        parts.append(f"qop={qop}")
        parts.append(f"nc={nc_hex}")
        parts.append(f'cnonce="{_escape_digest_quoted(cn)}"')
    return "Digest " + ", ".join(parts)


class DigestAuth(AuthStrategy):
    name = "digest"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = config or {}
        lb, account = self._pre_auth_check(transport, target, creds, cfg)
        user = str(creds.get("username") or creds.get("user") or "")
        password = str(creds.get("password") or "")
        verify_path = str(cfg.get("verify_path") or "/")
        if not verify_path.startswith("/"):
            verify_path = "/" + verify_path

        # Step 1: Unauthenticated challenge probe (clear any prior Authorization header / hook)
        transport.extra_headers.pop("Authorization", None)
        if hasattr(transport, "set_auth_hook"):
            transport.set_auth_hook(None)
        probe = transport.get(verify_path, allow_action=bool(cfg.get("allow_action", False)))
        if probe.status == 200:
            password = ""
            if lb is not None:
                lb.record_success(target.origin, account)
            return {"authenticated": True, "strategy": self.name, "username": user, "open": True}

        www_auth = probe.header("www-authenticate", "") or ""
        if probe.status != 401 or "digest" not in www_auth.lower():
            password = ""
            raise TransportError(
                f"Expected HTTP 401 Digest challenge, got HTTP {probe.status}"
            )

        challenge = _parse_digest_challenge(www_auth)
        algorithm = (challenge.get("algorithm") or "MD5").strip().upper()
        realm = challenge.get("realm", "")
        base_ha1 = _digest_hash(algorithm, f"{user}:{realm}:{password}")
        auth_val = build_digest_authorization(
            username=user,
            method="GET",
            uri=verify_path,
            challenge=challenge,
            nc=1,
            body=b"",
            ha1_override=base_ha1,
        )
        self._register_secrets(transport, password, base_ha1, auth_val)
        password = ""  # drop plaintext password immediately

        # Step 2: Single authenticated attempt
        resp = transport.get(
            verify_path,
            headers={"Authorization": auth_val},
            allow_action=bool(cfg.get("allow_action", False)),
        )
        if resp.status in (401, 403):
            if lb is not None:
                lb.record_failure(target.origin, account, f"Digest HTTP {resp.status}")
            raise AuthRejectedError(f"Digest auth rejected (HTTP {resp.status})")
        if resp.status not in (200, 204, 301, 302, 303):
            raise TransportError(f"Unexpected Digest auth response HTTP {resp.status}")

        # Install dynamic per-request Digest auth hook with monotonically incrementing nc
        nc_state = [1]
        saved_challenge = dict(challenge)

        def _digest_hook(method: str, req_path: str, body_bytes: bytes) -> dict[str, str]:
            nc_state[0] += 1
            hdr = build_digest_authorization(
                username=user,
                method=method,
                uri=req_path,
                challenge=saved_challenge,
                nc=nc_state[0],
                body=body_bytes,
                ha1_override=base_ha1,
            )
            return {"Authorization": hdr}

        if hasattr(transport, "set_auth_hook"):
            transport.set_auth_hook(_digest_hook)
        else:
            transport.extra_headers["Authorization"] = auth_val

        if lb is not None:
            lb.record_success(target.origin, account)
        return {
            "authenticated": True,
            "strategy": self.name,
            "username": user,
            "algorithm": algorithm,
            "realm": realm,
        }

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        if hasattr(transport, "set_auth_hook"):
            transport.set_auth_hook(None)
        transport.extra_headers.pop("Authorization", None)
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# 4. BearerAuth
# ---------------------------------------------------------------------------


class BearerAuth(AuthStrategy):
    name = "bearer"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = config or {}
        lb, account = self._pre_auth_check(transport, target, creds, cfg)
        self._warn_cleartext_if_http(transport, target)
        header_name = str(cfg.get("header_name") or "Authorization")
        prefix = str(cfg.get("prefix") if cfg.get("prefix") is not None else "Bearer")
        self._register_secrets(
            transport,
            creds.get("password"),
            creds.get("api_key"),
            creds.get("token"),
        )
        token = str(
            creds.get("token")
            or creds.get("api_key")
            or ("" if cfg.get("token_path") else (creds.get("password") or ""))
        )

        if not token and cfg.get("token_path"):
            payload = {
                str(cfg.get("username_field") or "username"): str(creds.get("username") or ""),
                str(cfg.get("password_field") or "password"): str(creds.get("password") or ""),
            }
            resp = transport.post(
                str(cfg["token_path"]),
                json_body=payload,
                allow_action=True,
            )
            payload.clear()
            if resp.status in (401, 403):
                if lb is not None:
                    lb.record_failure(target.origin, account, f"Token HTTP {resp.status}")
                raise AuthRejectedError(f"Bearer token endpoint rejected credentials (HTTP {resp.status})")
            if resp.status != 200:
                raise TransportError(f"Bearer token endpoint failed with HTTP {resp.status}")
            body_json = resp.json()
            tok_key = str(cfg.get("token_field") or "access_token")
            token = str(body_json.get(tok_key) or body_json.get("token") or "")

        if not token:
            raise AuthRejectedError("Missing bearer token")

        self._register_secrets(transport, token)
        hdr_val = f"{prefix} {token}".strip() if prefix else token
        transport.extra_headers[header_name] = hdr_val
        token = ""  # drop secret immediately

        verify_path = cfg.get("verify_path")
        if verify_path:
            vresp = transport.get(verify_path, allow_action=bool(cfg.get("allow_action", False)))
            if vresp.status in (401, 403):
                transport.extra_headers.pop(header_name, None)
                if lb is not None:
                    lb.record_failure(target.origin, account, f"Bearer HTTP {vresp.status}")
                raise AuthRejectedError(f"Bearer token rejected (HTTP {vresp.status})")
            if getattr(vresp, "is_http09", False):
                if vresp.status not in (None, 200) or not (vresp.text or "").strip():
                    transport.extra_headers.pop(header_name, None)
                    raise TransportError(f"Unexpected Bearer HTTP/0.9 verify response (status={vresp.status})")
            elif vresp.status not in (200, 204, 301, 302, 303):
                transport.extra_headers.pop(header_name, None)
                raise TransportError(f"Unexpected Bearer verify HTTP {vresp.status}")

        if lb is not None:
            lb.record_success(target.origin, account)
        return {"authenticated": True, "strategy": self.name, "header_name": header_name}

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        header_name = str(state.get("header_name") or "Authorization")
        transport.extra_headers.pop(header_name, None)
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# 5. FormCsrfAuth
# ---------------------------------------------------------------------------

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_CSRF_NAMES = (
    "csrf_token",
    "_csrf",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "_token",
    "csrf",
)


def _extract_csrf_token(
    html: str,
    field_name: str | None = None,
    custom_regex: str | None = None,
    *,
    password_field: str = "password",
) -> tuple[str | None, str | None]:
    raw_html = html or ""
    if custom_regex:
        try:
            validate_safe_regex(custom_regex)
        except ValueError as exc:
            raise SecurityPolicyError(f"Unsafe csrf_regex: {exc}") from exc
        clean = _HTML_COMMENT_RE.sub("", raw_html)[:MAX_REGEX_SCAN_CHARS]
        m = re.search(custom_regex, clean, re.I)
        if m:
            val = m.group(1) if m.lastindex else m.group(0)
            return (field_name or "csrf_token"), val

    candidates = [field_name] if field_name else list(_CSRF_NAMES)
    cand_low = [c.lower() for c in candidates if c]

    # Prefer DOM-parsed forms (HTMLParser is comment- and <script>-aware),
    # prioritizing the login form that contains the password input.
    forms = DomExtractor.extract_forms(raw_html, include_js_write=False)
    if forms:
        pw_low = (password_field or "password").lower()
        login_forms = [
            f for f in forms
            if any(
                inp.get("type", "").lower() == "password"
                or inp.get("name", "").lower() == pw_low
                for inp in f.get("inputs", [])
            )
        ]
        ordered_forms = login_forms if login_forms else forms
        for form in ordered_forms:
            for cname in cand_low:
                for inp in form.get("inputs", []):
                    if inp.get("name", "").lower() == cname:
                        val = inp.get("value", "")
                        if val != "":
                            return inp["name"], val

    # Fallback: <meta name="csrf-token" content="..."> via DOM parser
    root = DomExtractor.parse(raw_html)
    for node in root.iter_elements():
        if node.tag == "meta" and node.attrs.get("name", "").lower() in ("csrf-token", "xsrf-token"):
            content = node.attrs.get("content", "")
            if content:
                return (field_name or "csrf_token"), content

    # Final fallback for form-less HTML snippets containing standalone <input> tags
    if not forms:
        for cname in cand_low:
            for node in root.iter_elements():
                if node.tag == "input" and node.attrs.get("name", "").lower() == cname:
                    if "value" in node.attrs:
                        return node.attrs["name"], node.attrs["value"]

    return None, None


class FormCsrfAuth(AuthStrategy):
    name = "form_csrf"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = config or {}
        lb, account = self._pre_auth_check(transport, target, creds, cfg)
        self._warn_cleartext_if_http(transport, target)
        login_path = str(cfg.get("login_path") or "/login")
        action_path = str(cfg.get("action_path") or login_path)
        user_field = str(cfg.get("username_field") or "username")
        pass_field = str(cfg.get("password_field") or "password")
        csrf_field = cfg.get("csrf_field")
        csrf_regex = cfg.get("csrf_regex")
        fail_regex = cfg.get("fail_regex")
        csrf_required = bool(cfg.get("csrf_required", True))
        charset = str(cfg.get("charset") or "utf-8")

        # Validate configured regexes upfront before any network I/O
        if csrf_regex:
            try:
                validate_safe_regex(str(csrf_regex))
            except ValueError as exc:
                raise SecurityPolicyError(f"Unsafe csrf_regex: {exc}") from exc
        if fail_regex:
            try:
                validate_safe_regex(str(fail_regex))
            except ValueError as exc:
                raise SecurityPolicyError(f"Unsafe fail_regex: {exc}") from exc

        # Step 1: GET login form to fetch cookies & CSRF token
        get_resp = transport.get(login_path, allow_action=True)
        found_field, csrf_val = _extract_csrf_token(
            get_resp.text, csrf_field, csrf_regex, password_field=pass_field
        )
        if csrf_required and not csrf_val:
            raise TransportError(f"CSRF token not found on {login_path!r}")
        if csrf_val:
            self._register_secrets(transport, csrf_val)

        # Step 2: Single login POST
        user = str(creds.get("username") or creds.get("user") or "")
        password = str(creds.get("password") or "")
        fields: dict[str, Any] = dict(cfg.get("extra_fields") or {})
        fields[user_field] = user
        fields[pass_field] = password
        if found_field and csrf_val is not None:
            fields[found_field] = csrf_val

        extra_hdrs: dict[str, str] = {}
        if cfg.get("csrf_header") and csrf_val:
            extra_hdrs[str(cfg["csrf_header"])] = csrf_val

        password = ""  # drop secret from local scope before POST
        try:
            if cfg.get("as_json"):
                resp = transport.post(
                    action_path,
                    json_body=fields,
                    headers=extra_hdrs or None,
                    allow_action=True,
                )
            else:
                resp = transport.post(
                    action_path,
                    data=fields,
                    headers=extra_hdrs or None,
                    allow_action=True,
                    charset=charset,
                )
        finally:
            fields.clear()

        rejected = resp.status in (401, 403)
        if not rejected and fail_regex and re.search(str(fail_regex), (resp.text or "")[:MAX_REGEX_SCAN_CHARS], re.I):
            rejected = True
        if not rejected and cfg.get("reject_on_login_page", True) and resp.is_login_page:
            rejected = True

        if rejected:
            if lb is not None:
                lb.record_failure(target.origin, account, f"FormCsrf HTTP {resp.status}")
            raise AuthRejectedError(f"Form CSRF login rejected (HTTP {resp.status})")

        if getattr(resp, "is_http09", False):
            if resp.status not in (None, 200) or not (resp.text or "").strip():
                raise TransportError(f"Unexpected FormCsrf HTTP/0.9 response (status={resp.status})")
        elif resp.status not in (200, 204, 301, 302, 303):
            raise TransportError(f"Unexpected FormCsrf auth response HTTP {resp.status}")

        if lb is not None:
            lb.record_success(target.origin, account)
        return {
            "authenticated": True,
            "strategy": self.name,
            "username": user,
            "logout_path": cfg.get("logout_path"),
        }

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        logout_path = state.get("logout_path")
        if logout_path:
            try:
                transport.get(str(logout_path), allow_action=True)
            except Exception:
                pass
        if hasattr(transport, "cookie_jar"):
            transport.cookie_jar.clear()
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# 6. RsaGambitAuth (D-Link DES-1210 ISS RSA PKCS#1 v1.5 + Gambit URL Token)
# ---------------------------------------------------------------------------


class RsaGambitAuth(AuthStrategy):
    name = "rsa_gambit"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = config or {}
        lb, account = self._pre_auth_check(transport, target, creds, cfg)

        login_path = str(cfg.get("login_path") or "/")
        encrypt_js_path = str(cfg.get("encrypt_js_path") or "/Encrypt.js")
        post_path = str(cfg.get("post_path") or "/homepage.htm")
        expected_pin = cfg.get("pinned_spki_sha256") or getattr(transport, "pinned_spki_sha256", None)

        # Step 1: GET / & /Encrypt.js
        root = transport.get(login_path)
        m_user = re.search(r"var\s+LoginUser\s*=\s*'([^']*)'", root.text)
        m_browse = re.search(r"var\s+browsingPage\s*=\s*'([^']*)'", root.text)
        login_user = (m_user.group(1) if m_user else "") or str(creds.get("username") or "admin")
        browsing = (m_browse.group(1) if m_browse else "") or "index_dlink.htm"

        enc_resp = transport.get(encrypt_js_path)
        m_key = re.search(r"EN_DATA\s*=\s*'([A-Za-z0-9+/=\s]+)'", enc_resp.text)
        if not m_key:
            raise TransportError("Encrypt.js has no EN_DATA RSA public key")
        pub_b64 = m_key.group(1)

        password = str(creds.get("password") or "")
        enc_user, spki_sha256 = rsa_pkcs1_v15_encrypt_b64(
            pub_b64, login_user, expected_spki_sha256=expected_pin
        )
        enc_pass, _ = rsa_pkcs1_v15_encrypt_b64(
            pub_b64, password, expected_spki_sha256=expected_pin
        )
        self._register_secrets(transport, password, enc_pass)
        password = ""  # drop secret immediately

        fields = [
            ("pelican_ecryp", enc_user),
            ("pinkpanther_ecryp", enc_pass),
            ("BrowsingPage", browsing),
            ("currlang", "0"),
            ("changlang", "0"),
        ]
        try:
            resp = transport.post(post_path, data=fields, allow_action=True, charset="latin-1")
        finally:
            fields.clear()
            enc_pass = ""

        if "pinkpanther" in resp.text and "Encrypt.js" in resp.text:
            if lb is not None:
                lb.record_failure(target.origin, account, "RSA login page returned")
            raise AuthRejectedError("DES-1210 RSA login rejected (login page shown again)")
        if resp.status not in (None, 200, 302):
            raise TransportError(f"homepage.htm returned HTTP {resp.status}")

        m_tok = re.search(r"Gambit=([0-9A-Fa-f]{16,})", resp.text)
        has_gambit = False
        if m_tok:
            tok = m_tok.group(1)
            self._register_secrets(transport, tok)
            transport.url_query = f"Gambit={tok}"
            has_gambit = True
            tok = ""

        if lb is not None:
            lb.record_success(target.origin, account)
        return {
            "authenticated": True,
            "strategy": self.name,
            "username": login_user,
            "browsing_page": browsing,
            "spki_sha256": spki_sha256,
            "has_gambit": has_gambit,
            "logout_path": str(cfg.get("logout_path") or "/logout.htm"),
        }

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        logout_path = str(state.get("logout_path") or "/logout.htm")
        try:
            transport.get(logout_path, allow_action=True)
        except Exception:
            pass
        transport.url_query = ""
        if hasattr(transport, "cookie_jar"):
            transport.cookie_jar.clear()
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# 7. RomPagerCookieBasicAuth (D-Link DES-3028 Allegro RomPager 4.30)
# ---------------------------------------------------------------------------


class RomPagerCookieBasicAuth(AuthStrategy):
    name = "rompager_cookie_basic"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = config or {}
        lb, account = self._pre_auth_check(transport, target, creds, cfg)
        probe_path = str(cfg.get("probe_path") or "/html/Hmain.html")

        # Step 1: GET / -> extract JS synthetic cookie RpWebID=<hex>
        root = transport.get("/")
        m_rp = re.search(r"RpWebID=([0-9A-Za-z]+)", root.text)
        if m_rp:
            rp_val = m_rp.group(1)
            self._register_secrets(transport, rp_val)
            transport.cookie_jar.set_synthetic("RpWebID", rp_val, target.host, "/")

        # Step 2: GET probe_path WITHOUT credentials -> 401 Basic challenge
        challenge = transport.get(probe_path)
        if challenge.status == 200:
            if lb is not None:
                lb.record_success(target.origin, account)
            return {"authenticated": True, "strategy": self.name, "open": True}

        www_auth = (challenge.header("www-authenticate", "") or "").lower()
        if challenge.status != 401 or "basic" not in www_auth:
            raise TransportError(
                f"RomPager unexpected challenge: HTTP {challenge.status}"
            )

        user = str(creds.get("username") or creds.get("user") or "admin")
        password = str(creds.get("password") or "")
        token = base64.b64encode(f"{user}:{password}".encode("latin-1")).decode("ascii")
        self._register_secrets(transport, password, token)
        password = ""  # drop secret immediately

        transport.extra_headers["Authorization"] = f"Basic {token}"
        token = ""

        # Step 3: Single authenticated GET probe_path with same RpWebID cookie
        resp = transport.get(probe_path)
        if resp.status == 401:
            transport.extra_headers.pop("Authorization", None)
            if lb is not None:
                lb.record_failure(target.origin, account, "RomPager Basic 401")
            raise AuthRejectedError("RomPager HTTP 401 after Basic challenge answered")
        if resp.status != 200:
            raise TransportError(f"RomPager {probe_path} HTTP {resp.status} after auth")

        if lb is not None:
            lb.record_success(target.origin, account)
        return {"authenticated": True, "strategy": self.name, "username": user}

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        transport.extra_headers.pop("Authorization", None)
        if hasattr(transport, "cookie_jar"):
            transport.cookie_jar.delete("RpWebID", target.host)
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# 8. Des1228FormAuth (D-Link DES-1228 FW 1.11 HTTP/0.9 IP-Bound Session)
# ---------------------------------------------------------------------------


class Des1228FormAuth(AuthStrategy):
    name = "des1228_form"

    def authenticate(
        self,
        transport: Any,
        target: PinnedTarget,
        creds: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = config or {}
        lb, account = self._pre_auth_check(transport, target, creds, cfg)
        probe_path = str(cfg.get("probe_path") or "/dsDevice.js")

        password = str(creds.get("password") or "")
        fields = {"passwd": password, "post_url": "cgi_index."}
        self._register_secrets(transport, password)
        password = ""  # drop secret immediately

        try:
            transport.post("/", data=fields, allow_action=True, charset="latin-1")
        finally:
            fields.clear()

        # Single probe GET (never re-sends POST)
        probe = transport.get(probe_path)
        if probe.status in (401, 403) or probe.is_login_page:
            if lb is not None:
                lb.record_failure(target.origin, account, f"DES-1228 login rejected (status={probe.status})")
            raise AuthRejectedError("DES-1228 login rejected (login page or 401/403 on probe)")
        if getattr(probe, "is_http09", False):
            if probe.status not in (None, 200) or not (probe.text or "").strip():
                raise TransportError(f"Unexpected DES-1228 HTTP/0.9 probe response (status={probe.status})")
        elif probe.status not in (200, 204, 301, 302, 303):
            raise TransportError(f"Unexpected DES-1228 probe HTTP {probe.status}")

        if lb is not None:
            lb.record_success(target.origin, account)
        return {
            "authenticated": True,
            "strategy": self.name,
            "logout_path": str(cfg.get("logout_path") or "/cgi_login"),
        }

    def logout(self, transport: Any, target: PinnedTarget, state: dict[str, Any]) -> None:
        logout_path = str(state.get("logout_path") or "/cgi_login")
        try:
            transport.get(logout_path, allow_action=True)
        except Exception:
            pass
        state["authenticated"] = False


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

AUTH_REGISTRY: dict[str, type[AuthStrategy]] = {
    "none": NoAuth,
    "no_auth": NoAuth,
    "basic": BasicAuth,
    "digest": DigestAuth,
    "bearer": BearerAuth,
    "form_csrf": FormCsrfAuth,
    "rsa_gambit": RsaGambitAuth,
    "rompager_cookie_basic": RomPagerCookieBasicAuth,
    "des1228_form": Des1228FormAuth,
}


def get_auth_strategy(name: str) -> AuthStrategy:
    """Instantiate a registered AuthStrategy by name (case-insensitive)."""
    key = (name or "none").strip().lower()
    cls = AUTH_REGISTRY.get(key)
    if cls is None:
        raise KeyError(
            f"Unknown auth strategy {name!r}; available: {', '.join(sorted(AUTH_REGISTRY))}"
        )
    return cls()
