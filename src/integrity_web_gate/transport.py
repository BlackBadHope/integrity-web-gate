"""Hardened Universal HTTP/1.1 + HTTP/1.0 + HTTP/0.9 + TLS transport layer.

100% Python 3.11+ stdlib only. Implements:
- RawSocket & TLS/SSL transport pinned to `PinnedTarget.ip` (zero DNS rebinding)
- TLS verification by default, optional SPKI SHA-256 pinning, audited `insecure_tls`
- Optional HTTP/1.1 Keep-Alive connection pooling on the pinned IP socket
- Strict byte-exact chunked decoder blocking negative-hex `-6` infinite loops
- Streaming `max_response_bytes` cap inside every `recv()` & decompression bomb cap
- Single monotonic wall-clock `deadline` across connect/TLS/send/recv/redirects
- Multi-encoding cascade (BOM -> Content-Type -> <meta charset> -> default -> utf-8/cp1251/latin-1)
- RFC 6265 `CookieJar` with Browser<->HTTP export/import & automatic `SecretScrubber` tainting
- Payload builders: form, JSON, GraphQL, multipart/form-data
- Secret-scrubbed `CassetteRecorder` & deterministic offline `CassetteReplayTransport` with fault injection
"""
from __future__ import annotations

import base64
import codecs
import email.utils
import hashlib
import hmac
import json
import re
import secrets
import select
import socket
import ssl
import time
import urllib.parse
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .security import (
    ChallengeDetector,
    NetworkPolicy,
    PinnedTarget,
    SecretScrubber,
    SecurityPolicyError,
    SSRFBlockedError,
)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class TransportError(RuntimeError):
    """Base network/framing transport error."""


class DeadlineExceededError(TransportError):
    """Raised when the total wall-clock request/session deadline expires."""


class ResponseTooLargeError(TransportError):
    """Raised when a raw or decompressed response exceeds max_response_bytes."""


class AuthRejectedError(TransportError):
    """Raised when the remote endpoint explicitly rejects authentication."""


# ---------------------------------------------------------------------------
# Constants & Regexes
# ---------------------------------------------------------------------------

_CHUNK_SIZE_RE = re.compile(rb"^[0-9A-Fa-f]{1,8}$")
_STATUS_LINE_RE = re.compile(rb"^HTTP/(\d+\.\d+)\s+(\d{3})(?:\s+(.*))?$")
_CHARSET_HEADER_RE = re.compile(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)['\"]?", re.I)
_META_CHARSET_RE = re.compile(
    r"""<meta[^>]+charset\s*=\s*['"]?\s*([A-Za-z0-9._-]+)""", re.I
)
_LOGIN_PAGE_RE = re.compile(
    r"<title>\s*Login\s*</title>|name\s*=\s*['\"]?passwd\b|Enter your password|"
    r"pinkpanther.*jsencrypt|login_pos\(\)",
    re.I | re.S,
)
_CTRL_IN_MULTIPART_RE = re.compile(r"[\r\n\x00\"]")


# ---------------------------------------------------------------------------
# Hardened ASN.1 DER X.509 SPKI SHA-256 extractor (100% stdlib)
# ---------------------------------------------------------------------------


def _der_read_tlv(buf: bytes, offset: int) -> tuple[int, int, int, int]:
    """Read a single DER TLV at offset.

    Returns (tag, value_start, value_end, next_offset).
    Strictly rejects BER indefinite length (0x80), truncated buffers, and oversized lengths.
    """
    n = len(buf)
    if offset < 0 or offset + 2 > n:
        raise TransportError("Truncated DER TLV header")
    tag = buf[offset]
    length_byte = buf[offset + 1]
    pos = offset + 2
    if length_byte == 0x80:
        raise TransportError("BER indefinite length rejected in DER")
    if length_byte < 0x80:
        length = length_byte
    else:
        num_octets = length_byte & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + num_octets > n:
            raise TransportError("Invalid DER length encoding")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > n:
        raise TransportError("DER TLV length exceeds buffer bounds")
    return tag, pos, end, end


def extract_cert_spki_sha256(cert_der: bytes) -> str:
    """Extract lowercase SHA-256 hex digest of SubjectPublicKeyInfo from an X.509 DER cert."""
    if not cert_der:
        raise TransportError("Empty peer certificate DER")
    tag, cert_start, cert_end, _ = _der_read_tlv(cert_der, 0)
    if tag != 0x30:
        raise TransportError("X.509 certificate outer tag is not SEQUENCE")

    # First element of Certificate is tbsCertificate (SEQUENCE)
    tbs_tag, tbs_start, tbs_end, _ = _der_read_tlv(cert_der, cert_start)
    if tbs_tag != 0x30:
        raise TransportError("X.509 tbsCertificate is not SEQUENCE")

    # Walk children of tbsCertificate:
    # [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    cur = tbs_start
    idx = 0
    has_version = False
    spki_slice: bytes | None = None
    while cur < tbs_end:
        c_tag, _c_vs, _c_ve, c_next = _der_read_tlv(cert_der, cur)
        if idx == 0 and c_tag == 0xA0:
            has_version = True
        target_idx = 6 if has_version else 5
        if idx == target_idx:
            if c_tag != 0x30:
                raise TransportError("X.509 subjectPublicKeyInfo is not SEQUENCE")
            spki_slice = cert_der[cur:c_next]
            break
        cur = c_next
        idx += 1

    if spki_slice is None:
        raise TransportError("Could not locate SubjectPublicKeyInfo in X.509 certificate")
    return hashlib.sha256(spki_slice).hexdigest()


# ---------------------------------------------------------------------------
# HttpResponse
# ---------------------------------------------------------------------------


@dataclass
class HttpResponse:
    """Normalized HTTP response supporting HTTP/1.1, HTTP/1.0, and HTTP/0.9."""

    status: int | None
    reason: str
    headers: dict[str, str]
    set_cookies: list[str]
    raw_bytes: bytes
    text: str
    encoding: str
    url: str
    elapsed_ms: float
    http_version: str
    is_http09: bool
    truncated: bool = False

    def json(self) -> Any:
        return json.loads(self.text)

    def header(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name.lower(), default)

    @property
    def is_login_page(self) -> bool:
        return bool(_LOGIN_PAGE_RE.search(self.text))

    def redirect_target(self) -> str | None:
        """Return Location header if present, or short JS location.href redirect stub."""
        loc = self.headers.get("location")
        if loc:
            return loc.strip()
        if len(self.text) < 600:
            m = re.search(r"""location(?:\.href)?\s*=\s*['"]([^'"\r\n]+)['"]""", self.text)
            if m:
                return m.group(1).strip()
        return None


# ---------------------------------------------------------------------------
# RFC 6265 CookieJar with Browser<->HTTP Handoff & Auto-Scrubbing
# ---------------------------------------------------------------------------


@dataclass
class _CookieEntry:
    name: str
    value: str
    domain: str
    path: str
    secure: bool = False
    http_only: bool = False
    expires: float | None = None
    host_only: bool = True


class CookieJar:
    """RFC 6265 cookie jar with synthetic cookie injection, export/import, and SecretScrubber tainting."""

    def __init__(self, scrubber: SecretScrubber | None = None) -> None:
        self._scrubber = scrubber
        self._cookies: dict[tuple[str, str, str], _CookieEntry] = {}

    def attach_scrubber(self, scrubber: SecretScrubber) -> None:
        self._scrubber = scrubber
        for entry in self._cookies.values():
            if entry.value:
                self._scrubber.register(entry.value)

    @staticmethod
    def _default_path(request_path: str) -> str:
        p = (request_path or "/").split("?", 1)[0]
        if not p.startswith("/"):
            return "/"
        if p == "/" or p.count("/") == 1:
            return "/"
        return p.rsplit("/", 1)[0] or "/"

    def _register_secret(self, value: str) -> None:
        if self._scrubber is not None and value:
            self._scrubber.register(value)

    def add_from_header(
        self, header_value: str, request_host: str, request_path: str = "/"
    ) -> None:
        if not header_value or "=" not in header_value:
            return
        parts = [p.strip() for p in header_value.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            return
        name, _, value = parts[0].partition("=")
        name = name.strip()
        value = value.strip()
        if not name or re.search(r"[\x00-\x1f\x7f]", name + value):
            return

        domain = request_host.lower()
        host_only = True
        path = self._default_path(request_path)
        secure = False
        http_only = False
        expires: float | None = None
        delete_now = False

        for attr in parts[1:]:
            if "=" in attr:
                ak, _, av = attr.partition("=")
                ak_l = ak.strip().lower()
                av_s = av.strip()
                if ak_l == "domain" and av_s:
                    cand = av_s.lstrip(".").lower()
                    req_l = request_host.lower()
                    if req_l == cand or req_l.endswith("." + cand):
                        domain = cand
                        host_only = False
                    else:
                        return  # RFC 6265: ignore mismatched domain attribute
                elif ak_l == "path" and av_s.startswith("/"):
                    path = av_s
                elif ak_l == "max-age":
                    try:
                        max_age = int(av_s)
                        if max_age <= 0:
                            delete_now = True
                        else:
                            expires = time.time() + max_age
                    except ValueError:
                        pass
                elif ak_l == "expires" and expires is None:
                    try:
                        dt = email.utils.parsedate_to_datetime(av_s)
                        if dt is not None:
                            ts = dt.timestamp()
                            if ts <= time.time():
                                delete_now = True
                            else:
                                expires = ts
                    except Exception:
                        pass
            else:
                al = attr.lower()
                if al == "secure":
                    secure = True
                elif al == "httponly":
                    http_only = True

        key = (domain, path, name)
        if delete_now:
            self._cookies.pop(key, None)
            return

        self._register_secret(value)
        self._cookies[key] = _CookieEntry(
            name=name,
            value=value,
            domain=domain,
            path=path,
            secure=secure,
            http_only=http_only,
            expires=expires,
            host_only=host_only,
        )

    def ingest_set_cookies(
        self, set_cookie_headers: list[str], request_host: str, request_path: str = "/"
    ) -> None:
        for hdr in set_cookie_headers:
            self.add_from_header(hdr, request_host, request_path)

    def set_synthetic(
        self,
        name: str,
        value: str,
        domain: str,
        path: str = "/",
        *,
        secure: bool = False,
        http_only: bool = False,
        expires: float | None = None,
    ) -> None:
        if not name or re.search(r"[\x00-\x1f\x7f;\r\n]", name):
            raise SecurityPolicyError(f"Invalid synthetic cookie name: {name!r}")
        if re.search(r"[\x00-\x1f\x7f\r\n]", value):
            raise SecurityPolicyError(f"Invalid control char in synthetic cookie value for {name!r}")
        dom = domain.lstrip(".").lower()
        host_only = not domain.startswith(".")
        norm_path = path if path.startswith("/") else "/" + path
        self._register_secret(value)
        self._cookies[(dom, norm_path, name)] = _CookieEntry(
            name=name,
            value=value,
            domain=dom,
            path=norm_path,
            secure=secure,
            http_only=http_only,
            expires=expires,
            host_only=host_only,
        )

    def _domain_matches(self, entry: _CookieEntry, host: str) -> bool:
        h = host.lower()
        if entry.host_only:
            return h == entry.domain
        return h == entry.domain or h.endswith("." + entry.domain)

    @staticmethod
    def _path_matches(cookie_path: str, req_path: str) -> bool:
        rp = (req_path or "/").split("?", 1)[0]
        if not rp.startswith("/"):
            rp = "/" + rp
        if rp == cookie_path:
            return True
        if rp.startswith(cookie_path):
            if cookie_path.endswith("/"):
                return True
            if len(rp) > len(cookie_path) and rp[len(cookie_path)] == "/":
                return True
        return False

    def header_for(self, host: str, path: str = "/", secure: bool = False) -> str:
        now = time.time()
        expired_keys: list[tuple[str, str, str]] = []
        matched: list[_CookieEntry] = []
        for k, entry in self._cookies.items():
            if entry.expires is not None and entry.expires <= now:
                expired_keys.append(k)
                continue
            if entry.secure and not secure:
                continue
            if self._domain_matches(entry, host) and self._path_matches(entry.path, path):
                matched.append(entry)
        for k in expired_keys:
            self._cookies.pop(k, None)
        # RFC 6265: longer paths first
        matched.sort(key=lambda e: (-len(e.path), e.name))
        return "; ".join(f"{e.name}={e.value}" for e in matched)

    def export_list(self) -> list[dict[str, Any]]:
        """Export cookies in Browser/Playwright-compatible list-of-dicts format."""
        now = time.time()
        out: list[dict[str, Any]] = []
        for e in self._cookies.values():
            if e.expires is not None and e.expires <= now:
                continue
            out.append(
                {
                    "name": e.name,
                    "value": e.value,
                    "domain": e.domain if e.host_only else f".{e.domain}",
                    "path": e.path,
                    "secure": e.secure,
                    "httpOnly": e.http_only,
                    "expires": e.expires if e.expires is not None else -1,
                }
            )
        return out

    def import_list(self, cookies: list[dict[str, Any]]) -> None:
        """Import cookies from Browser/Playwright handoff and auto-taint values in SecretScrubber."""
        for c in cookies:
            name = str(c.get("name", ""))
            value = str(c.get("value", ""))
            domain = str(c.get("domain", ""))
            path = str(c.get("path", "/") or "/")
            if not name or not domain:
                continue
            exp_raw = c.get("expires")
            expires: float | None = None
            if isinstance(exp_raw, (int, float)) and exp_raw > 0:
                expires = float(exp_raw)
            self.set_synthetic(
                name=name,
                value=value,
                domain=domain,
                path=path,
                secure=bool(c.get("secure", False)),
                http_only=bool(c.get("httpOnly", c.get("http_only", False))),
                expires=expires,
            )

    def delete(self, name: str, domain: str | None = None) -> None:
        to_del = [
            k
            for k in self._cookies
            if k[2] == name and (domain is None or k[0] == domain.lstrip(".").lower())
        ]
        for k in to_del:
            self._cookies.pop(k, None)

    def clear(self) -> None:
        self._cookies.clear()


# ---------------------------------------------------------------------------
# Byte-exact Chunked Decoder, Bomb-Safe Decompressor, Encoding Cascade
# ---------------------------------------------------------------------------


def _dechunk_bytes(data: bytes, max_bytes: int) -> bytes:
    """Strictly decode HTTP chunked transfer-coding bytes.

    Validates chunk-size strictly with `^[0-9A-Fa-f]{1,8}$` (blocks negative-hex `-6` infinite loop!)
    and enforces cumulative decoded size <= `max_bytes`.
    """
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        crlf = data.find(b"\r\n", i)
        sep_len = 2
        if crlf < 0:
            lf = data.find(b"\n", i)
            if lf < 0:
                raise TransportError("Malformed chunked stream: missing chunk-size terminator")
            crlf = lf
            sep_len = 1
        raw_size_line = data[i:crlf]
        size_part = raw_size_line.split(b";", 1)[0].strip(b" \t")
        if not _CHUNK_SIZE_RE.fullmatch(size_part):
            raise TransportError(
                f"Invalid chunked transfer size token: {size_part[:32]!r}"
            )
        size = int(size_part, 16)
        data_start = crlf + sep_len
        if size == 0:
            break
        if len(out) + size > max_bytes:
            raise ResponseTooLargeError(
                f"Chunked response exceeds max_response_bytes ({max_bytes})"
            )
        data_end = data_start + size
        if data_end > n:
            raise TransportError("Truncated chunk payload in chunked stream")
        out.extend(data[data_start:data_end])
        if data[data_end : data_end + 2] == b"\r\n":
            i = data_end + 2
        elif data[data_end : data_end + 1] == b"\n":
            i = data_end + 1
        else:
            raise TransportError("Malformed chunked stream: missing CRLF after chunk payload")
    return bytes(out)


def _decompress_bytes(data: bytes, content_encoding: str, max_bytes: int) -> bytes:
    """Decompress gzip/deflate body with strict decompression-bomb cap (`max_bytes`)."""
    enc = (content_encoding or "").strip().lower()
    if not enc or enc == "identity":
        return data

    # Handle comma-separated encodings in reverse order (RFC 7231)
    codings = [c.strip() for c in enc.split(",") if c.strip()]
    buf = data
    for coding in reversed(codings):
        if coding == "identity":
            continue
        if coding in ("gzip", "x-gzip"):
            buf = _zlib_decompress_bounded(buf, 16 + zlib.MAX_WBITS, max_bytes)
        elif coding == "deflate":
            try:
                buf = _zlib_decompress_bounded(buf, zlib.MAX_WBITS, max_bytes)
            except zlib.error:
                buf = _zlib_decompress_bounded(buf, -zlib.MAX_WBITS, max_bytes)
        else:
            # Unknown coding: leave raw bytes untouched
            break
    return buf


def _zlib_decompress_bounded(data: bytes, wbits: int, max_bytes: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = bytearray()
    step = 16384
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        chunk = view[offset : offset + step]
        offset += step
        remaining = max_bytes - len(out)
        piece = decomp.decompress(chunk, remaining + 1)
        out.extend(piece)
        if len(out) > max_bytes:
            raise ResponseTooLargeError(
                f"Decompressed body exceeds max_response_bytes ({max_bytes}) [bomb guard]"
            )
        while decomp.unconsumed_tail:
            remaining = max_bytes - len(out)
            if remaining <= 0:
                raise ResponseTooLargeError(
                    f"Decompressed body exceeds max_response_bytes ({max_bytes}) [bomb guard]"
                )
            piece = decomp.decompress(decomp.unconsumed_tail, remaining + 1)
            out.extend(piece)
            if len(out) > max_bytes:
                raise ResponseTooLargeError(
                    f"Decompressed body exceeds max_response_bytes ({max_bytes}) [bomb guard]"
                )
    tail = decomp.flush(max(1, max_bytes - len(out) + 1))
    out.extend(tail)
    if len(out) > max_bytes:
        raise ResponseTooLargeError(
            f"Decompressed body exceeds max_response_bytes ({max_bytes}) [bomb guard]"
        )
    return bytes(out)


def _normalize_charset(name: str | None) -> str | None:
    if not name:
        return None
    cleaned = name.strip().strip("\"'").lower()
    try:
        return codecs.lookup(cleaned).name
    except LookupError:
        return None


def _decode_bytes(
    raw_bytes: bytes,
    content_type: str | None = None,
    default_charset: str | None = None,
) -> tuple[str, str]:
    """Decode bytes using cascade: Content-Type -> <meta charset> -> BOM -> default -> utf-8/cp1251/latin-1."""
    if not raw_bytes:
        return "", _normalize_charset(default_charset) or "utf-8"

    # 1. Explicit Content-Type charset header
    if content_type:
        m = _CHARSET_HEADER_RE.search(content_type)
        if m:
            cs = _normalize_charset(m.group(1))
            if cs:
                return raw_bytes.decode(cs, errors="replace"), cs

    # 2. HTML <meta charset="..."> / <meta http-equiv="Content-Type" ... charset=...>
    head_ascii = raw_bytes[:4096].decode("latin-1", errors="ignore")
    m_meta = _META_CHARSET_RE.search(head_ascii)
    if m_meta:
        cs = _normalize_charset(m_meta.group(1))
        if cs:
            return raw_bytes.decode(cs, errors="replace"), cs

    # 3. BOM detection
    if raw_bytes.startswith(codecs.BOM_UTF8):
        return raw_bytes.decode("utf-8-sig", errors="replace"), "utf-8"
    if raw_bytes.startswith(codecs.BOM_UTF16_LE):
        return raw_bytes.decode("utf-16-le", errors="replace").lstrip("\ufeff"), "utf-16-le"
    if raw_bytes.startswith(codecs.BOM_UTF16_BE):
        return raw_bytes.decode("utf-16-be", errors="replace").lstrip("\ufeff"), "utf-16-be"

    # 4. Explicit profile/transport default charset
    norm_def = _normalize_charset(default_charset)
    if norm_def:
        return raw_bytes.decode(norm_def, errors="replace"), norm_def

    # 5. Fallback cascade: strict utf-8 -> cp1251 -> latin-1
    try:
        return raw_bytes.decode("utf-8", errors="strict"), "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        return raw_bytes.decode("cp1251", errors="strict"), "cp1251"
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1", errors="replace"), "latin-1"


# ---------------------------------------------------------------------------
# Payload Builders
# ---------------------------------------------------------------------------


def encode_form(
    fields: dict[str, Any] | list[tuple[str, Any]], charset: str = "utf-8"
) -> tuple[bytes, str]:
    """Encode form fields as application/x-www-form-urlencoded with explicit charset."""
    cs = _normalize_charset(charset) or "utf-8"
    items = list(fields.items()) if isinstance(fields, dict) else list(fields)
    encoded_pairs: list[tuple[bytes, bytes]] = []
    for k, v in items:
        kb = str(k).encode(cs, errors="strict")
        vb = str(v).encode(cs, errors="strict")
        encoded_pairs.append((kb, vb))
    body = urllib.parse.urlencode(encoded_pairs).encode("ascii")
    ctype = (
        "application/x-www-form-urlencoded"
        if cs == "iso8859-1"
        else f"application/x-www-form-urlencoded; charset={charset}"
    )
    return body, ctype


def encode_json(obj: Any) -> tuple[bytes, str]:
    """Encode an object as UTF-8 JSON."""
    body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return body, "application/json; charset=utf-8"


def encode_graphql(
    query: str,
    variables: dict[str, Any] | None = None,
    operation_name: str | None = None,
) -> tuple[bytes, str]:
    """Encode a GraphQL query payload as UTF-8 JSON."""
    payload: dict[str, Any] = {"query": str(query)}
    if variables is not None:
        payload["variables"] = variables
    if operation_name is not None:
        payload["operationName"] = str(operation_name)
    return encode_json(payload)


def encode_multipart(
    fields: dict[str, Any] | list[tuple[str, Any]] | None = None,
    files: (
        dict[str, tuple[str, bytes] | tuple[str, bytes, str]]
        | list[tuple[str, str, bytes] | tuple[str, str, bytes, str]]
        | None
    ) = None,
    *,
    charset: str = "utf-8",
    boundary: str | None = None,
) -> tuple[bytes, str]:
    """Encode multipart/form-data payload with CRLF/quote injection defense."""
    cs = _normalize_charset(charset) or "utf-8"
    bnd = boundary or f"----WebDrvBoundary{secrets.token_hex(12)}"
    if _CTRL_IN_MULTIPART_RE.search(bnd):
        raise SecurityPolicyError("Invalid characters in multipart boundary")

    bnd_b = bnd.encode("ascii")
    buf = bytearray()

    field_items = (
        list(fields.items())
        if isinstance(fields, dict)
        else (list(fields) if fields else [])
    )
    for name, value in field_items:
        name_s = str(name)
        if _CTRL_IN_MULTIPART_RE.search(name_s):
            raise SecurityPolicyError(f"Unsafe character in multipart field name: {name_s!r}")
        buf.extend(b"--" + bnd_b + b"\r\n")
        buf.extend(f'Content-Disposition: form-data; name="{name_s}"\r\n\r\n'.encode("utf-8"))
        val_b = value if isinstance(value, (bytes, bytearray)) else str(value).encode(cs)
        buf.extend(val_b)
        buf.extend(b"\r\n")

    file_items: list[tuple[str, str, bytes, str]] = []
    if isinstance(files, dict):
        for fname_field, fspec in files.items():
            if len(fspec) == 2:
                fn, content = fspec
                ctype = "application/octet-stream"
            else:
                fn, content, ctype = fspec
            file_items.append((str(fname_field), str(fn), bytes(content), str(ctype)))
    elif files:
        for item in files:
            if len(item) == 3:
                fld, fn, content = item
                ctype = "application/octet-stream"
            else:
                fld, fn, content, ctype = item
            file_items.append((str(fld), str(fn), bytes(content), str(ctype)))

    for fld, fn, content, ctype in file_items:
        if _CTRL_IN_MULTIPART_RE.search(fld) or _CTRL_IN_MULTIPART_RE.search(fn):
            raise SecurityPolicyError("Unsafe character in multipart file field/filename")
        if re.search(r"[\r\n\x00]", ctype):
            raise SecurityPolicyError("Unsafe character in multipart Content-Type")
        buf.extend(b"--" + bnd_b + b"\r\n")
        buf.extend(
            f'Content-Disposition: form-data; name="{fld}"; filename="{fn}"\r\n'.encode("utf-8")
        )
        buf.extend(f"Content-Type: {ctype}\r\n\r\n".encode("ascii"))
        buf.extend(content)
        buf.extend(b"\r\n")

    buf.extend(b"--" + bnd_b + b"--\r\n")
    return bytes(buf), f"multipart/form-data; boundary={bnd}"


# ---------------------------------------------------------------------------
# UniversalTransport
# ---------------------------------------------------------------------------


class UniversalTransport:
    """Hardened RawSocket + TLS HTTP/1.1/1.0/0.9 transport pinned to a single IP."""

    def __init__(
        self,
        target: PinnedTarget | str,
        *,
        policy: NetworkPolicy | None = None,
        scrubber: SecretScrubber | None = None,
        cookie_jar: CookieJar | None = None,
        telemetry: Any | None = None,
        cassette: "CassetteRecorder | None" = None,
        connect_timeout_s: float = 10.0,
        default_deadline_s: float = 30.0,
        max_response_bytes: int = 10 * 1024 * 1024,
        verify_tls: bool = True,
        insecure_tls: bool = False,
        cafile: str | None = None,
        pinned_spki_sha256: str | None = None,
        http_version: str = "1.1",
        keep_alive: bool = False,
        user_agent: str = "UniversalWebDriver/1.0",
        accept: str = "*/*",
        default_charset: str | None = None,
        extra_headers: dict[str, str] | None = None,
        url_query: str = "",
        rate_limit_ms: float = 0.0,
        profile_name: str = "generic",
    ) -> None:
        self.policy = policy if policy is not None else NetworkPolicy()
        self.scrubber = scrubber if scrubber is not None else SecretScrubber()
        self.cookie_jar = (
            cookie_jar if cookie_jar is not None else CookieJar(scrubber=self.scrubber)
        )
        self.cookie_jar.attach_scrubber(self.scrubber)
        self.telemetry = telemetry
        self.cassette = cassette
        self.target: PinnedTarget = (
            target if isinstance(target, PinnedTarget) else self.policy.resolve_and_pin(target)
        )
        self.connect_timeout_s = max(0.1, float(connect_timeout_s))
        self.default_deadline_s = max(0.1, float(default_deadline_s))
        self.max_response_bytes = max(1, int(max_response_bytes))
        self.verify_tls = bool(verify_tls) and not bool(insecure_tls)
        self.insecure_tls = bool(insecure_tls)
        self.cafile = cafile
        self.pinned_spki_sha256 = (
            pinned_spki_sha256.lower().replace(":", "").strip() if pinned_spki_sha256 else None
        )
        self.http_version = http_version if http_version in ("1.0", "1.1") else "1.1"
        self.keep_alive = bool(keep_alive)
        self.user_agent = user_agent
        self.accept = accept
        self.default_charset = default_charset
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        self.url_query = url_query
        self.rate_limit_ms = max(0.0, float(rate_limit_ms))
        self.profile_name = profile_name

        self._pooled_sock: socket.socket | None = None
        self._pooled_target: PinnedTarget | None = None
        self._auth_hook: Any | None = None
        self._last_req_ts: float = 0.0
        self.warnings: list[dict[str, Any]] = []
        self.connections_opened: int = 0
        self.connections_reused: int = 0

        if self.insecure_tls:
            warn_msg = (
                f"insecure_tls=True enabled for {self.target.origin}; "
                "TLS certificate verification disabled"
            )
            self.warnings.append({"code": "INSECURE_TLS", "message": warn_msg})
            if self.telemetry is not None and hasattr(self.telemetry, "log_warning"):
                self.telemetry.log_warning("INSECURE_TLS", warn_msg, profile=self.profile_name)

    def set_auth_hook(self, hook: Any | None) -> None:
        """Register or clear a per-request auth header callback `(method, req_path, body_bytes) -> dict[str, str]`."""
        self._auth_hook = hook

    def close(self) -> None:
        if self._pooled_sock is not None:
            try:
                self._pooled_sock.close()
            except OSError:
                pass
            self._pooled_sock = None
            self._pooled_target = None

    def __enter__(self) -> "UniversalTransport":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # -- Low-level socket & TLS management -----------------------------------

    def _remaining(self, deadline: float, phase: str) -> float:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise DeadlineExceededError(f"Deadline exceeded during {phase}")
        return rem

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self.verify_tls:
            ctx = ssl.create_default_context(cafile=self.cafile)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _open_socket(self, target: PinnedTarget, deadline: float) -> socket.socket:
        timeout = min(self.connect_timeout_s, self._remaining(deadline, "connect"))
        try:
            raw_sock = socket.create_connection((target.ip, target.port), timeout=timeout)
        except socket.timeout:
            raise DeadlineExceededError(
                f"Connect deadline exceeded for {target.origin}"
            ) from None
        except OSError as exc:
            raise TransportError(
                f"Connect failed to {target.origin}: {type(exc).__name__}"
            ) from None

        self.connections_opened += 1
        if target.scheme != "https":
            return raw_sock

        ctx = self._build_ssl_context()
        try:
            raw_sock.settimeout(self._remaining(deadline, "tls_handshake"))
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=target.host)
        except ssl.SSLError as exc:
            raw_sock.close()
            raise TransportError(f"TLS handshake/verify failed for {target.origin}: {exc}") from None
        except socket.timeout:
            raw_sock.close()
            raise DeadlineExceededError(f"TLS handshake deadline exceeded for {target.origin}") from None
        except OSError as exc:
            raw_sock.close()
            raise TransportError(f"TLS wrap error for {target.origin}: {type(exc).__name__}") from None

        if self.pinned_spki_sha256:
            try:
                peer_der = tls_sock.getpeercert(binary_form=True)
                actual_pin = extract_cert_spki_sha256(peer_der or b"")
            except Exception as exc:
                tls_sock.close()
                raise SecurityPolicyError(f"Failed to verify SPKI pin: {exc}") from None
            if not hmac.compare_digest(actual_pin, self.pinned_spki_sha256):
                tls_sock.close()
                raise SecurityPolicyError(
                    f"TLS SPKI SHA-256 pin mismatch for {target.origin}: "
                    f"expected {self.pinned_spki_sha256[:12]}..., got {actual_pin[:12]}..."
                )
        return tls_sock

    def _acquire_socket(self, target: PinnedTarget, deadline: float) -> tuple[socket.socket, bool]:
        if (
            self.keep_alive
            and self.http_version == "1.1"
            and self._pooled_sock is not None
            and self._pooled_target == target
        ):
            sock = self._pooled_sock
            self._pooled_sock = None
            self._pooled_target = None
            dirty = False
            try:
                if isinstance(sock, ssl.SSLSocket) and sock.pending() > 0:
                    dirty = True
                else:
                    readable, _, _ = select.select([sock], [], [], 0)
                    if readable:
                        dirty = True
            except (OSError, ValueError):
                dirty = True
            if not dirty:
                self.connections_reused += 1
                return sock, True
            try:
                sock.close()
            except OSError:
                pass
        self.close()
        return self._open_socket(target, deadline), False

    def _recv_exact_bounded(
        self,
        sock: socket.socket,
        deadline: float,
        existing: bytearray,
        target_len: int,
        total_counter: list[int],
    ) -> bytes:
        while len(existing) < target_len:
            rem_time = self._remaining(deadline, "recv_body")
            sock.settimeout(rem_time)
            want = min(16384, target_len - len(existing))
            try:
                chunk = sock.recv(want)
            except socket.timeout:
                raise DeadlineExceededError("Wall-clock deadline exceeded during recv") from None
            except OSError as exc:
                raise TransportError(f"Socket recv error: {type(exc).__name__}") from None
            if not chunk:
                raise TransportError(
                    f"Truncated response body: expected {target_len} bytes, got {len(existing)}"
                )
            total_counter[0] += len(chunk)
            if total_counter[0] > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Response exceeded max_response_bytes ({self.max_response_bytes})"
                )
            existing.extend(chunk)
        return bytes(existing[:target_len])

    def _recv_until_eof_bounded(
        self,
        sock: socket.socket,
        deadline: float,
        existing: bytearray,
        total_counter: list[int],
    ) -> bytes:
        while True:
            rem_time = self._remaining(deadline, "recv_eof")
            sock.settimeout(rem_time)
            budget = self.max_response_bytes - total_counter[0]
            try:
                chunk = sock.recv(min(16384, budget + 1))
            except socket.timeout:
                raise DeadlineExceededError("Wall-clock deadline exceeded during recv") from None
            except OSError as exc:
                raise TransportError(f"Socket recv error: {type(exc).__name__}") from None
            if not chunk:
                break
            total_counter[0] += len(chunk)
            if total_counter[0] > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Response exceeded max_response_bytes ({self.max_response_bytes})"
                )
            existing.extend(chunk)
        return bytes(existing)

    def _recv_chunked_bounded(
        self,
        sock: socket.socket,
        deadline: float,
        buf: bytearray,
        total_counter: list[int],
    ) -> bytes:
        """Read HTTP/1.1 (or RomPager HTTP/1.0) chunked body streaming from socket."""
        out = bytearray()

        def ensure_bytes(min_len: int) -> bool:
            while len(buf) < min_len:
                rem_time = self._remaining(deadline, "recv_chunk")
                sock.settimeout(rem_time)
                budget = self.max_response_bytes - total_counter[0]
                try:
                    piece = sock.recv(min(16384, max(1, budget + 1)))
                except socket.timeout:
                    raise DeadlineExceededError("Wall-clock deadline exceeded during chunk recv") from None
                except OSError as exc:
                    raise TransportError(f"Socket recv error in chunked body: {type(exc).__name__}") from None
                if not piece:
                    return False
                total_counter[0] += len(piece)
                if total_counter[0] > self.max_response_bytes:
                    raise ResponseTooLargeError(
                        f"Chunked stream exceeded max_response_bytes ({self.max_response_bytes})"
                    )
                buf.extend(piece)
            return True

        def read_line() -> bytes:
            while True:
                idx_crlf = buf.find(b"\r\n")
                if idx_crlf >= 0:
                    line = bytes(buf[:idx_crlf])
                    del buf[: idx_crlf + 2]
                    return line
                idx_lf = buf.find(b"\n")
                if idx_lf >= 0:
                    line = bytes(buf[:idx_lf])
                    del buf[: idx_lf + 1]
                    return line
                if len(buf) > 4096:
                    raise TransportError("Chunk header line too long")
                if not ensure_bytes(len(buf) + 1):
                    raise TransportError("Unexpected EOF reading chunk size line")

        while True:
            size_line = read_line()
            size_part = size_line.split(b";", 1)[0].strip(b" \t")
            if not _CHUNK_SIZE_RE.fullmatch(size_part):
                raise TransportError(
                    f"Invalid chunked transfer size token: {size_part[:32]!r}"
                )
            size = int(size_part, 16)
            if size == 0:
                # Consume optional trailer headers up to empty line (best effort if server closes)
                while True:
                    if not buf and not ensure_bytes(1):
                        break
                    if buf.startswith(b"\r\n"):
                        del buf[:2]
                        break
                    if buf.startswith(b"\n"):
                        del buf[:1]
                        break
                    line = read_line()
                    if not line:
                        break
                break

            if len(out) + size > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Decoded chunked body exceeds max_response_bytes ({self.max_response_bytes})"
                )

            if not ensure_bytes(size):
                raise TransportError("Truncated chunk payload before EOF")
            out.extend(buf[:size])
            del buf[:size]

            # Consume trailing CRLF after chunk payload
            if not ensure_bytes(1):
                raise TransportError("Missing CRLF after chunk payload")
            if buf.startswith(b"\r\n"):
                del buf[:2]
            elif buf.startswith(b"\r"):
                if ensure_bytes(2) and buf.startswith(b"\r\n"):
                    del buf[:2]
                else:
                    raise TransportError("Malformed CRLF after chunk payload")
            elif buf.startswith(b"\n"):
                del buf[:1]
            else:
                raise TransportError("Expected CRLF after chunk payload")

        return bytes(out)

    def _exchange_once(
        self,
        target: PinnedTarget,
        method: str,
        req_path: str,
        req_headers: list[tuple[str, str]],
        body_bytes: bytes,
        deadline: float,
    ) -> tuple[HttpResponse, int]:
        # Build wire request
        head_lines = [f"{method} {req_path} HTTP/{self.http_version}"]
        for k, v in req_headers:
            head_lines.append(f"{k}: {v}")
        wire_head = ("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1")
        wire_req = wire_head + body_bytes

        # Try once on pooled socket, fall back to fresh socket if stale keep-alive EOF
        last_err: Exception | None = None
        for attempt in range(2):
            sock, was_reused = self._acquire_socket(target, deadline)
            keep_socket = False
            try:
                sock.settimeout(self._remaining(deadline, "sendall"))
                sock.sendall(wire_req)
                resp, can_reuse = self._read_response(
                    sock, target, method, req_path, deadline
                )
                keep_socket = (
                    can_reuse
                    and self.keep_alive
                    and self.http_version == "1.1"
                )
                return resp, len(wire_req)
            except (DeadlineExceededError, ResponseTooLargeError, SecurityPolicyError):
                raise
            except (TransportError, OSError) as exc:
                last_err = exc
                if was_reused and attempt == 0:
                    continue
                if isinstance(exc, TransportError):
                    raise
                raise TransportError(f"Exchange failed: {type(exc).__name__}") from None
            finally:
                if keep_socket:
                    self._pooled_sock = sock
                    self._pooled_target = target
                else:
                    try:
                        sock.close()
                    except OSError:
                        pass

        assert last_err is not None
        raise TransportError(str(last_err))

    def _read_response(
        self,
        sock: socket.socket,
        target: PinnedTarget,
        method: str,
        req_path: str,
        deadline: float,
    ) -> tuple[HttpResponse, bool]:
        t0 = time.monotonic()
        total_counter = [0]
        buf = bytearray()
        header_end = -1
        sep_len = 4
        is_http09 = False

        # Phase 1: read until header terminator or confirm HTTP/0.9
        while True:
            rem_time = self._remaining(deadline, "recv_headers")
            sock.settimeout(rem_time)
            budget = self.max_response_bytes - total_counter[0]
            try:
                chunk = sock.recv(min(8192, max(1, budget + 1)))
            except socket.timeout:
                raise DeadlineExceededError("Wall-clock deadline exceeded reading headers") from None
            except OSError as exc:
                raise TransportError(f"Socket recv error reading headers: {type(exc).__name__}") from None

            if not chunk:
                if not buf:
                    raise TransportError("Empty response (connection closed by peer)")
                is_http09 = not buf.startswith(b"HTTP/")
                break

            total_counter[0] += len(chunk)
            if total_counter[0] > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Response exceeded max_response_bytes ({self.max_response_bytes})"
                )
            buf.extend(chunk)

            if len(buf) >= 5 and not buf.startswith(b"HTTP/"):
                is_http09 = True
                break

            idx4 = buf.find(b"\r\n\r\n")
            if idx4 >= 0:
                header_end = idx4
                sep_len = 4
                break
            idx2 = buf.find(b"\n\n")
            if idx2 >= 0:
                header_end = idx2
                sep_len = 2
                break
            if len(buf) > 131_072:
                raise TransportError("HTTP response headers exceed 128 KiB limit")

        full_url = f"{target.origin}{req_path}"

        # HTTP/0.9 bare body (e.g. DES-1228 FW 1.11)
        if is_http09 or header_end < 0:
            raw_body = self._recv_until_eof_bounded(sock, deadline, buf, total_counter)
            text, enc = _decode_bytes(raw_body, None, self.default_charset)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return (
                HttpResponse(
                    status=None,
                    reason="",
                    headers={},
                    set_cookies=[],
                    raw_bytes=raw_body,
                    text=text,
                    encoding=enc,
                    url=full_url,
                    elapsed_ms=elapsed_ms,
                    http_version="0.9",
                    is_http09=True,
                ),
                False,
            )

        head_bytes = bytes(buf[:header_end])
        rest = bytearray(buf[header_end + sep_len :])
        lines = head_bytes.splitlines()
        if not lines:
            raise TransportError("Empty HTTP status line")

        m_status = _STATUS_LINE_RE.match(lines[0])
        if not m_status:
            raise TransportError(f"Malformed HTTP status line: {lines[0][:64]!r}")

        http_ver = m_status.group(1).decode("ascii")
        status = int(m_status.group(2))
        reason = (m_status.group(3) or b"").decode("latin-1", errors="replace").strip()

        headers: dict[str, str] = {}
        set_cookies: list[str] = []
        content_lengths: list[str] = []
        transfer_encodings: list[str] = []
        for raw_line in lines[1:]:
            if b":" not in raw_line:
                continue
            k_b, _, v_b = raw_line.partition(b":")
            k = k_b.decode("latin-1", errors="replace").strip().lower()
            v = v_b.decode("latin-1", errors="replace").strip()
            if k:
                if k == "set-cookie":
                    set_cookies.append(v)
                elif k == "content-length":
                    for part in v.split(","):
                        content_lengths.append(part.strip())
                elif k == "transfer-encoding":
                    transfer_encodings.append(v)
                headers[k] = v

        # RFC 7230 §3.3.3: reject CL+TE ambiguity and conflicting duplicate Content-Length headers
        if transfer_encodings and content_lengths:
            raise TransportError(
                "Ambiguous HTTP framing: response contains both Transfer-Encoding and Content-Length"
            )
        if len(content_lengths) > 1 and len(set(content_lengths)) > 1:
            raise TransportError(
                f"Conflicting duplicate Content-Length headers: {content_lengths!r}"
            )

        # Determine body framing
        conn_hdr = headers.get("connection", "").lower()
        te_tokens = [
            tok.strip().lower()
            for te_val in transfer_encodings
            for tok in te_val.split(",")
            if tok.strip()
        ]
        cl_hdr = content_lengths[0] if content_lengths else None

        can_reuse = (
            http_ver == "1.1"
            and "close" not in conn_hdr
        ) or (http_ver == "1.0" and "keep-alive" in conn_hdr)

        if method == "HEAD" or status in (204, 304) or (100 <= status < 200):
            raw_body = b""
            if len(rest) > 0:
                can_reuse = False
        elif "chunked" in te_tokens:
            raw_body = self._recv_chunked_bounded(sock, deadline, rest, total_counter)
            if len(rest) > 0:
                can_reuse = False
        elif cl_hdr is not None:
            try:
                content_len = int(cl_hdr.strip())
                if content_len < 0:
                    raise ValueError("negative Content-Length")
            except ValueError:
                raise TransportError(f"Invalid Content-Length: {cl_hdr!r}") from None
            if content_len > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Content-Length {content_len} exceeds max_response_bytes ({self.max_response_bytes})"
                )
            raw_body = self._recv_exact_bounded(sock, deadline, rest, content_len, total_counter)
            if len(rest) > content_len:
                can_reuse = False
        else:
            raw_body = self._recv_until_eof_bounded(sock, deadline, rest, total_counter)
            can_reuse = False

        # Decompress gzip/deflate with bomb cap
        ce_hdr = headers.get("content-encoding", "")
        if ce_hdr and raw_body:
            try:
                raw_body = _decompress_bytes(raw_body, ce_hdr, self.max_response_bytes)
            except zlib.error as exc:
                raise TransportError(f"Corrupt {ce_hdr} response body: {exc}") from None

        text, enc = _decode_bytes(raw_body, headers.get("content-type"), self.default_charset)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return (
            HttpResponse(
                status=status,
                reason=reason,
                headers=headers,
                set_cookies=set_cookies,
                raw_bytes=raw_body,
                text=text,
                encoding=enc,
                url=full_url,
                elapsed_ms=elapsed_ms,
                http_version=http_ver,
                is_http09=False,
            ),
            can_reuse,
        )

    # -- High-level Request API ----------------------------------------------

    def _prepare_path(
        self, path: str, params: dict[str, Any] | list[tuple[str, Any]] | None
    ) -> str:
        if not isinstance(path, str):
            raise SSRFBlockedError(f"Invalid request path type: {type(path).__name__}")
        raw = path
        if raw.startswith("//"):
            raise SSRFBlockedError(f"Protocol-relative URL blocked in request path: {raw!r}")
        path_prefix = raw.split("?", 1)[0].split("#", 1)[0]
        if "://" in path_prefix:
            u = urllib.parse.urlsplit(raw)
            if not u.scheme or not u.netloc:
                raise SSRFBlockedError(f"Malformed absolute URL in request path: {raw!r}")
            u_scheme = u.scheme.lower()
            u_host = (u.hostname or "").lower()
            u_port = u.port or (443 if u_scheme == "https" else 80)
            if (
                u_scheme != self.target.scheme.lower()
                or u_host != self.target.host.lower()
                or u_port != self.target.port
            ):
                raise SSRFBlockedError(
                    f"Cross-origin URL blocked in request path: {raw!r} "
                    f"(allowed origin: {self.target.origin})"
                )
            p = u.path or "/"
            if u.query:
                p = f"{p}?{u.query}"
        else:
            p = raw if raw.startswith("/") else "/" + raw
        parts = urllib.parse.urlsplit(p)
        query_items = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if params:
            extra_items = list(params.items()) if isinstance(params, dict) else list(params)
            for k, v in extra_items:
                query_items.append((str(k), str(v)))
        if self.url_query:
            existing_keys = {k.lower() for k, _ in query_items}
            for k, v in urllib.parse.parse_qsl(self.url_query, keep_blank_values=True):
                if k.lower() not in existing_keys:
                    query_items.append((k, v))
        new_query = urllib.parse.urlencode(query_items) if query_items else ""
        base_path = parts.path or "/"
        return f"{base_path}?{new_query}" if new_query else base_path

    def _encode_body(
        self,
        data: bytes | str | dict[str, Any] | list[tuple[str, Any]] | None,
        json_body: Any | None,
        multipart: Any | None,
        charset: str | None,
    ) -> tuple[bytes, str | None]:
        if json_body is not None:
            return encode_json(json_body)
        if multipart is not None:
            if isinstance(multipart, dict):
                return encode_multipart(
                    fields=multipart.get("fields"),
                    files=multipart.get("files"),
                    charset=charset or "utf-8",
                )
            if isinstance(multipart, tuple) and len(multipart) == 2:
                return encode_multipart(
                    fields=multipart[0],
                    files=multipart[1],
                    charset=charset or "utf-8",
                )
            raise TypeError("multipart must be (fields, files) tuple or {'fields': ..., 'files': ...}")
        if data is None:
            return b"", None
        if isinstance(data, (bytes, bytearray)):
            return bytes(data), None
        if isinstance(data, str):
            cs = charset or self.default_charset or "utf-8"
            return data.encode(cs), f"text/plain; charset={cs}"
        if isinstance(data, (dict, list)):
            return encode_form(data, charset=charset or self.default_charset or "utf-8")
        raise TypeError(f"Unsupported data body type: {type(data).__name__}")

    def request(
        self,
        method: str,
        path: str = "/",
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | list[tuple[str, Any]] | None = None,
        data: bytes | str | dict[str, Any] | list[tuple[str, Any]] | None = None,
        json_body: Any | None = None,
        multipart: Any | None = None,
        follow_redirects: bool = True,
        deadline_s: float | None = None,
        allow_action: bool = False,
        check_challenge: bool = True,
        charset: str | None = None,
    ) -> HttpResponse:
        cur_method = method.upper()
        cur_target = self.target
        cur_path = self._prepare_path(path, params)
        body_bytes, auto_ctype = self._encode_body(data, json_body, multipart, charset)

        total_budget = self.default_deadline_s if deadline_s is None else float(deadline_s)
        deadline = time.monotonic() + total_budget

        redirects_followed = 0
        while True:
            # Policy check on method & path (CRLF / ACTION_DENY / SECRET_DENY)
            self.policy.check_request_path(cur_method, cur_path, allow_action=allow_action)

            # Optional rate limiting (bounded by deadline)
            if self.rate_limit_ms > 0 and self._last_req_ts > 0:
                wait_s = (self.rate_limit_ms / 1000.0) - (time.monotonic() - self._last_req_ts)
                if wait_s > 0:
                    rem = self._remaining(deadline, "rate_limit")
                    if wait_s >= rem:
                        raise DeadlineExceededError("Deadline exceeded during rate limit wait")
                    time.sleep(wait_s)

            # Assemble headers
            merged: dict[str, str] = {
                "Host": cur_target.host_header,
                "User-Agent": self.user_agent,
                "Accept": self.accept,
                "Accept-Encoding": "gzip, deflate",
                "Connection": (
                    "keep-alive"
                    if (self.keep_alive and self.http_version == "1.1")
                    else "close"
                ),
            }
            for k, v in self.extra_headers.items():
                merged[k] = v
            if self._auth_hook is not None:
                hook_hdrs = self._auth_hook(cur_method, cur_path, body_bytes)
                if hook_hdrs:
                    for k, v in hook_hdrs.items():
                        merged[k] = v
            if headers:
                for k, v in headers.items():
                    merged[k] = v

            # Inject CookieJar header if caller didn't explicitly supply Cookie
            has_cookie_hdr = any(k.lower() == "cookie" for k in merged)
            if not has_cookie_hdr:
                cookie_val = self.cookie_jar.header_for(
                    cur_target.host, cur_path, secure=(cur_target.scheme == "https")
                )
                if cookie_val:
                    merged["Cookie"] = cookie_val

            has_ctype = any(k.lower() == "content-type" for k in merged)
            if auto_ctype and not has_ctype:
                merged["Content-Type"] = auto_ctype
            if body_bytes or cur_method in ("POST", "PUT", "PATCH"):
                if not any(k.lower() == "content-length" for k in merged):
                    merged["Content-Length"] = str(len(body_bytes))

            # Strictly validate every outgoing header (blocks CRLF / NUL / control chars)
            validated_headers: list[tuple[str, str]] = []
            for k, v in merged.items():
                self.policy.validate_header(k, v)
                validated_headers.append((k, v))

            self._last_req_ts = time.monotonic()
            error_code: str | None = None
            resp: HttpResponse | None = None
            bytes_out = len(body_bytes)
            t_hop = time.monotonic()
            try:
                resp, bytes_out = self._exchange_once(
                    cur_target, cur_method, cur_path, validated_headers, body_bytes, deadline
                )
            except Exception as exc:
                error_code = type(exc).__name__
                if self.telemetry is not None:
                    self.telemetry.log_hop(
                        method=cur_method,
                        url=f"{cur_target.origin}{cur_path}",
                        status=None,
                        latency_ms=(time.monotonic() - t_hop) * 1000.0,
                        bytes_in=0,
                        bytes_out=bytes_out,
                        profile=self.profile_name,
                        device_writes=1 if cur_method in ("POST", "PUT", "DELETE", "PATCH") else 0,
                        error_code=error_code,
                    )
                raise

            # Ingest cookies (auto-taints into SecretScrubber)
            if resp.set_cookies:
                self.cookie_jar.ingest_set_cookies(resp.set_cookies, cur_target.host, cur_path)

            # Record telemetry & cassette
            if self.telemetry is not None:
                self.telemetry.log_hop(
                    method=cur_method,
                    url=resp.url,
                    status=resp.status,
                    latency_ms=resp.elapsed_ms,
                    bytes_in=len(resp.raw_bytes),
                    bytes_out=bytes_out,
                    profile=self.profile_name,
                    device_writes=1 if cur_method in ("POST", "PUT", "DELETE", "PATCH") else 0,
                    error_code=None,
                )

            if self.cassette is not None:
                self.cassette.record(
                    method=cur_method,
                    url=resp.url,
                    request_headers=dict(validated_headers),
                    response=resp,
                )

            # Fail-closed CAPTCHA / anti-bot gate
            if check_challenge:
                ChallengeDetector.assert_no_challenge(
                    resp.status, resp.headers, resp.text, url=resp.url
                )

            # Handle HTTP redirects (preserving ?query, enforcing same-origin & no downgrade)
            if (
                follow_redirects
                and resp.status in (301, 302, 303, 307, 308)
                and resp.headers.get("location")
            ):
                if redirects_followed >= self.policy.max_redirects:
                    raise TransportError(
                        f"Exceeded max_redirects ({self.policy.max_redirects})"
                    )
                loc = resp.headers["location"]
                cur_target, cur_path = self.policy.validate_redirect(
                    cur_target, loc, base_path=cur_path.split("?", 1)[0]
                )
                redirects_followed += 1
                if resp.status == 303 or (resp.status in (301, 302) and cur_method == "POST"):
                    cur_method = "GET"
                    body_bytes = b""
                    auto_ctype = None
                continue

            return resp

    def get(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("GET", path, **kwargs)

    def post(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("POST", path, **kwargs)

    def put(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("DELETE", path, **kwargs)

    def patch(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("PATCH", path, **kwargs)

    def head(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("HEAD", path, **kwargs)


# ---------------------------------------------------------------------------
# CassetteRecorder & CassetteReplayTransport (Deterministic Offline Replay)
# ---------------------------------------------------------------------------


class CassetteRecorder:
    """Records secret-scrubbed HAR-lite JSON cassettes preserving HTTP/0.9, headers, and raw bytes."""

    def __init__(self, scrubber: SecretScrubber | None = None) -> None:
        self.scrubber = scrubber if scrubber is not None else SecretScrubber()
        self.entries: list[dict[str, Any]] = []

    def record(
        self,
        *,
        method: str,
        url: str,
        request_headers: dict[str, str],
        response: HttpResponse,
    ) -> dict[str, Any]:
        parsed = urllib.parse.urlsplit(url)
        raw_path = parsed.path or "/"
        if parsed.query:
            raw_path = f"{raw_path}?{parsed.query}"

        scrubbed_raw = self.scrubber.scrub_bytes(response.raw_bytes)
        # Also scrub text-level patterns (e.g. Gambit=..., Cookie:, Authorization:) if textual
        ctype = response.headers.get("content-type", "").lower()
        is_textual = response.is_http09 or any(
            t in ctype for t in ("text/", "json", "javascript", "xml", "html", "urlencoded")
        ) or not ctype
        if is_textual and scrubbed_raw:
            try:
                decoded = scrubbed_raw.decode(response.encoding or "utf-8", errors="strict")
                scrubbed_text = self.scrubber.scrub_text(decoded)
                if scrubbed_text != decoded:
                    scrubbed_raw = scrubbed_text.encode(response.encoding or "utf-8", errors="replace")
            except Exception:
                pass

        entry: dict[str, Any] = {
            "method": method.upper(),
            "url": self.scrubber.scrub_text(url),
            "path": self.scrubber.scrub_text(raw_path),
            "request_headers": self.scrubber.scrub_headers(request_headers),
            "status": response.status,
            "reason": response.reason,
            "http_version": response.http_version,
            "is_http09": response.is_http09,
            "headers": self.scrubber.scrub_headers(response.headers),
            "set_cookies": [SecretScrubber.REDACTED for _ in response.set_cookies],
            "raw_bytes_b64": base64.b64encode(scrubbed_raw).decode("ascii"),
            "encoding": response.encoding,
        }
        self.entries.append(entry)
        return entry

    def to_dict(self) -> dict[str, Any]:
        return {"format": "integrity-web-gate-cassette-v1", "entries": list(self.entries)}

    def save(self, path: Path | str) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        return p

    @classmethod
    def load(cls, path: Path | str) -> list[dict[str, Any]]:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(data, dict) and "entries" in data:
            return list(data["entries"])
        if isinstance(data, list):
            return list(data)
        raise ValueError("Invalid cassette JSON format")


class CassetteReplayTransport:
    """Deterministic offline replay transport with fault injection (zero live sockets)."""

    def __init__(
        self,
        cassette: list[dict[str, Any]] | dict[str, Any] | Path | str,
        *,
        target: PinnedTarget | None = None,
        policy: NetworkPolicy | None = None,
        scrubber: SecretScrubber | None = None,
        cookie_jar: CookieJar | None = None,
        telemetry: Any | None = None,
        fault: str | None = None,
        strict_order: bool = False,
        max_response_bytes: int = 10 * 1024 * 1024,
        profile_name: str = "replay",
    ) -> None:
        if isinstance(cassette, (str, Path)):
            self._entries = CassetteRecorder.load(cassette)
        elif isinstance(cassette, dict) and "entries" in cassette:
            self._entries = list(cassette["entries"])
        elif isinstance(cassette, list):
            self._entries = list(cassette)
        else:
            raise TypeError("cassette must be path, dict, or list of entries")

        self.policy = policy if policy is not None else NetworkPolicy(allow_loopback=True)
        self.scrubber = scrubber if scrubber is not None else SecretScrubber()
        self.cookie_jar = (
            cookie_jar if cookie_jar is not None else CookieJar(scrubber=self.scrubber)
        )
        self.telemetry = telemetry
        self.target = target or PinnedTarget(
            host="127.0.0.1", ip="127.0.0.1", port=80, scheme="http", origin="http://127.0.0.1"
        )
        self.fault = fault
        self.strict_order = strict_order
        self.max_response_bytes = max_response_bytes
        self.profile_name = profile_name
        self.extra_headers: dict[str, str] = {}
        self.url_query: str = ""
        self._auth_hook: Any | None = None
        self._cursor: int = 0
        self._consumed: set[int] = set()

    def set_auth_hook(self, hook: Any | None) -> None:
        self._auth_hook = hook

    def close(self) -> None:
        pass

    def __enter__(self) -> "CassetteReplayTransport":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _inject_fault(self, fault: str, url: str, check_challenge: bool) -> HttpResponse:
        if fault == "rst":
            raise TransportError("Simulated TCP connection reset (RST)")
        if fault == "timeout":
            raise DeadlineExceededError("Simulated wall-clock deadline timeout")
        if fault == "neg_chunk":
            # Feed hostile negative-hex chunk through real _dechunk_bytes (must raise TransportError!)
            _dechunk_bytes(b"  -6\r\nhello\r\n0\r\n\r\n", self.max_response_bytes)
            raise TransportError("Expected negative chunk failure")
        if fault == "captcha":
            body = (
                '<html><head><title>Just a moment...</title></head>'
                '<body><div class="cf-turnstile" data-sitekey="test"></div>'
                '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
                "</body></html>"
            )
            resp = HttpResponse(
                status=403,
                reason="Forbidden",
                headers={"cf-mitigated": "challenge", "content-type": "text/html"},
                set_cookies=[],
                raw_bytes=body.encode("utf-8"),
                text=body,
                encoding="utf-8",
                url=url,
                elapsed_ms=0.5,
                http_version="1.1",
                is_http09=False,
            )
            if check_challenge:
                ChallengeDetector.assert_no_challenge(resp.status, resp.headers, resp.text, url=url)
            return resp
        if fault == "500":
            body = "Internal Server Error"
            return HttpResponse(
                status=500,
                reason="Internal Server Error",
                headers={"content-type": "text/plain"},
                set_cookies=[],
                raw_bytes=body.encode("utf-8"),
                text=body,
                encoding="utf-8",
                url=url,
                elapsed_ms=0.5,
                http_version="1.1",
                is_http09=False,
            )
        raise ValueError(f"Unknown replay fault mode: {fault!r}")

    def _match_entry(self, method: str, req_path: str) -> dict[str, Any]:
        if self.strict_order:
            if self._cursor >= len(self._entries):
                raise TransportError(f"Cassette exhausted at {method} {req_path}")
            entry = self._entries[self._cursor]
            self._cursor += 1
            return entry

        scrubbed_req = self.scrubber.scrub_text(req_path)
        for idx, entry in enumerate(self._entries):
            if idx in self._consumed:
                continue
            if entry.get("method", "").upper() == method and (
                entry.get("path") == req_path or entry.get("path") == scrubbed_req
            ):
                self._consumed.add(idx)
                return entry

        # Fallback: match path without query if Gambit/token changed
        req_base = req_path.split("?", 1)[0]
        for idx, entry in enumerate(self._entries):
            if idx in self._consumed:
                continue
            e_base = str(entry.get("path", "")).split("?", 1)[0]
            if entry.get("method", "").upper() == method and e_base == req_base:
                self._consumed.add(idx)
                return entry

        raise TransportError(f"No matching cassette entry for {method} {req_path}")

    def request(
        self,
        method: str,
        path: str = "/",
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | list[tuple[str, Any]] | None = None,
        data: Any | None = None,
        json_body: Any | None = None,
        multipart: Any | None = None,
        follow_redirects: bool = True,
        deadline_s: float | None = None,
        allow_action: bool = False,
        check_challenge: bool = True,
        charset: str | None = None,
        fault: str | None = None,
    ) -> HttpResponse:
        cur_method = method.upper()
        p = path if path.startswith("/") else "/" + path
        if params:
            parts = urllib.parse.urlsplit(p)
            q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            extra_items = list(params.items()) if isinstance(params, dict) else list(params)
            q.extend((str(k), str(v)) for k, v in extra_items)
            p = f"{parts.path or '/'}?{urllib.parse.urlencode(q)}"

        self.policy.check_request_path(cur_method, p, allow_action=allow_action)
        if headers:
            for k, v in headers.items():
                self.policy.validate_header(k, v)

        url = f"{self.target.origin}{p}"
        active_fault = fault if fault is not None else self.fault
        if active_fault:
            return self._inject_fault(active_fault, url, check_challenge)

        entry = self._match_entry(cur_method, p)
        raw_bytes = base64.b64decode(entry.get("raw_bytes_b64", ""))
        if len(raw_bytes) > self.max_response_bytes:
            raise ResponseTooLargeError("Cassette response exceeds max_response_bytes")

        enc = str(entry.get("encoding") or "utf-8")
        text = raw_bytes.decode(enc, errors="replace")
        resp = HttpResponse(
            status=entry.get("status"),
            reason=str(entry.get("reason", "")),
            headers={str(k).lower(): str(v) for k, v in (entry.get("headers") or {}).items()},
            set_cookies=list(entry.get("set_cookies") or []),
            raw_bytes=raw_bytes,
            text=text,
            encoding=enc,
            url=str(entry.get("url") or url),
            elapsed_ms=0.2,
            http_version=str(entry.get("http_version") or "1.1"),
            is_http09=bool(entry.get("is_http09", False)),
        )

        if self.telemetry is not None:
            self.telemetry.log_hop(
                method=cur_method,
                url=resp.url,
                status=resp.status,
                latency_ms=resp.elapsed_ms,
                bytes_in=len(resp.raw_bytes),
                bytes_out=0,
                tier="replay",
                profile=self.profile_name,
            )

        if check_challenge:
            ChallengeDetector.assert_no_challenge(
                resp.status, resp.headers, resp.text, url=resp.url
            )
        return resp

    def get(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("GET", path, **kwargs)

    def post(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("POST", path, **kwargs)

    def put(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return self.request("DELETE", path, **kwargs)
