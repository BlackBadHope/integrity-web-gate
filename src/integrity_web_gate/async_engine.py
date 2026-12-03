"""Async Fleet, HTTP/2-capable, and Hardened Stdlib Async Transport Engine.

100% Python 3.11+ stdlib core. Optional `h2` / `httpx` HTTP/2 support is strictly
lazy via `importlib.util.find_spec` (zero top-level third-party imports).

Implements:
- `h2_available()` / `httpx_available()` lazy capability probes
- `AsyncCircuitBreaker` per-origin state machine (`closed` -> `open` -> `half_open`)
- `AsyncRateLimiter` per-host token bucket + per-host `asyncio.Semaphore`
- `AsyncUniversalTransport` pure-stdlib `asyncio.open_connection` (TCP + TLS/ALPN)
  with full `NetworkPolicy` enforcement, streaming `max_response_bytes` cap,
  single monotonic wall-clock `deadline`, byte-exact `_dechunk_bytes` + bomb-safe
  `_decompress_bytes`, multi-encoding cascade, `SecretScrubber`, fail-closed
  `ChallengeDetector`, `CookieJar`, and optional lazy HTTP/2 adapter hook
- `FleetTask`, `FleetResult`, `FleetSummary`, and `AsyncFleetRunner` with global
  concurrency semaphore, bounded queue backpressure, rate limiting, and circuit breaker
"""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import importlib.util
import ipaddress
import math
import ssl
import time
import urllib.parse
import warnings
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from .security import (
    ChallengeDetector,
    NetworkPolicy,
    PinnedTarget,
    SecretScrubber,
    SecurityPolicyError,
    SSRFBlockedError,
)
from .transport import (
    _CHUNK_SIZE_RE,
    _STATUS_LINE_RE,
    CookieJar,
    DeadlineExceededError,
    HttpResponse,
    ResponseTooLargeError,
    TransportError,
    _dechunk_bytes,
    _decode_bytes,
    _decompress_bytes,
    encode_form,
    encode_json,
    encode_multipart,
    extract_cert_spki_sha256,
)

# ---------------------------------------------------------------------------
# Lazy Optional HTTP/2 Probes (ZERO top-level imports)
# ---------------------------------------------------------------------------


def h2_available() -> bool:
    """Return True if the optional `h2` package is importable (without importing it)."""
    return importlib.util.find_spec("h2") is not None


def httpx_available() -> bool:
    """Return True if the optional `httpx` package is importable (without importing it)."""
    return importlib.util.find_spec("httpx") is not None


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class CircuitOpenError(TransportError):
    """Raised when an origin's AsyncCircuitBreaker is in the open state."""


# ---------------------------------------------------------------------------
# AsyncCircuitBreaker
# ---------------------------------------------------------------------------


@dataclass
class _OriginCircuit:
    state: str = "closed"  # "closed" | "open" | "half_open"
    consecutive_failures: int = 0
    opened_at: float = 0.0
    half_open_probe_in_flight: bool = False
    half_open_probe_started_at: float = 0.0


class AsyncCircuitBreaker:
    """Per-origin async circuit breaker (`closed` -> `open` -> `half_open`)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_s: float = 30.0,
        half_open_probe_ttl_s: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout_s <= 0:
            raise ValueError("recovery_timeout_s must be > 0")
        if half_open_probe_ttl_s <= 0:
            raise ValueError("half_open_probe_ttl_s must be > 0")
        self.failure_threshold = int(failure_threshold)
        self.recovery_timeout_s = float(recovery_timeout_s)
        self.half_open_probe_ttl_s = float(half_open_probe_ttl_s)
        self._clock = clock
        self._circuits: dict[str, _OriginCircuit] = {}
        self._lock = asyncio.Lock()

    def _get_or_create(self, origin: str) -> _OriginCircuit:
        key = origin.lower()
        circuit = self._circuits.get(key)
        if circuit is None:
            circuit = _OriginCircuit()
            self._circuits[key] = circuit
        return circuit

    def state(self, origin: str) -> str:
        """Inspect current effective state for an origin without mutating probes."""
        circuit = self._circuits.get(origin.lower())
        if circuit is None:
            return "closed"
        if circuit.state == "open":
            if (self._clock() - circuit.opened_at) >= self.recovery_timeout_s:
                return "half_open"
        return circuit.state

    async def before_request(self, origin: str) -> None:
        """Gate a request for `origin`; raises CircuitOpenError if circuit is open."""
        async with self._lock:
            circuit = self._get_or_create(origin)
            now = self._clock()
            if circuit.state == "open":
                elapsed = now - circuit.opened_at
                if elapsed < self.recovery_timeout_s:
                    remaining = max(0.0, self.recovery_timeout_s - elapsed)
                    raise CircuitOpenError(
                        f"Circuit open for {origin} (retry in {remaining:.2f}s)"
                    )
                circuit.state = "half_open"
                circuit.half_open_probe_in_flight = True
                circuit.half_open_probe_started_at = now
                return
            if circuit.state == "half_open":
                if circuit.half_open_probe_in_flight:
                    if (now - circuit.half_open_probe_started_at) < self.half_open_probe_ttl_s:
                        raise CircuitOpenError(
                            f"Circuit half-open probe already in flight for {origin}"
                        )
                circuit.half_open_probe_in_flight = True
                circuit.half_open_probe_started_at = now

    def release_probe_nowait(self, origin: str) -> None:
        """Synchronously release an in-flight half-open probe (safe inside CancelledError finally)."""
        circuit = self._circuits.get(origin.lower())
        if circuit is not None and circuit.state == "half_open" and circuit.half_open_probe_in_flight:
            circuit.half_open_probe_in_flight = False
            circuit.half_open_probe_started_at = 0.0

    async def release_probe(self, origin: str) -> None:
        """Release an in-flight half-open probe without recording success/failure."""
        async with self._lock:
            self.release_probe_nowait(origin)

    async def record_success(self, origin: str) -> None:
        """Record a successful response for `origin` (closes half-open/closed circuit)."""
        async with self._lock:
            circuit = self._get_or_create(origin)
            circuit.state = "closed"
            circuit.consecutive_failures = 0
            circuit.opened_at = 0.0
            circuit.half_open_probe_in_flight = False
            circuit.half_open_probe_started_at = 0.0

    async def record_failure(self, origin: str) -> str:
        """Record a failure for `origin`; returns the resulting circuit state."""
        async with self._lock:
            circuit = self._get_or_create(origin)
            circuit.consecutive_failures += 1
            if (
                circuit.state == "half_open"
                or circuit.consecutive_failures >= self.failure_threshold
            ):
                circuit.state = "open"
                circuit.opened_at = self._clock()
                circuit.half_open_probe_in_flight = False
            return circuit.state

    def reset(self, origin: str | None = None) -> None:
        """Reset one origin or all origins back to closed."""
        if origin is None:
            self._circuits.clear()
        else:
            self._circuits.pop(origin.lower(), None)

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """Return a read-only summary of tracked origins."""
        out: dict[str, dict[str, Any]] = {}
        for origin, c in self._circuits.items():
            out[origin] = {
                "state": self.state(origin),
                "consecutive_failures": c.consecutive_failures,
            }
        return out


# ---------------------------------------------------------------------------
# AsyncRateLimiter
# ---------------------------------------------------------------------------


@dataclass
class _HostBucket:
    tokens: float
    last_refill: float
    lock: asyncio.Lock
    semaphore: asyncio.Semaphore


class AsyncRateLimiter:
    """Async per-host token bucket + per-host concurrency semaphore."""

    def __init__(
        self,
        *,
        requests_per_second: float = 0.0,
        burst: int | None = None,
        per_host_concurrency: int = 8,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if requests_per_second < 0:
            raise ValueError("requests_per_second must be >= 0")
        if per_host_concurrency < 1:
            raise ValueError("per_host_concurrency must be >= 1")
        self.requests_per_second = float(requests_per_second)
        if burst is not None:
            if burst < 1:
                raise ValueError("burst must be >= 1")
            self.burst = int(burst)
        elif self.requests_per_second > 0:
            self.burst = max(1, math.ceil(self.requests_per_second))
        else:
            self.burst = 1
        self.per_host_concurrency = int(per_host_concurrency)
        self._clock = clock
        self._buckets: dict[str, _HostBucket] = {}

    def _get_bucket(self, host: str) -> _HostBucket:
        key = host.lower()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _HostBucket(
                tokens=float(self.burst),
                last_refill=self._clock(),
                lock=asyncio.Lock(),
                semaphore=asyncio.Semaphore(self.per_host_concurrency),
            )
            self._buckets[key] = bucket
        return bucket

    @contextlib.asynccontextmanager
    async def acquire(
        self, host: str, *, deadline: float | None = None
    ) -> AsyncIterator[None]:
        """Acquire per-host concurrency slot and rate-limit token."""
        bucket = self._get_bucket(host)
        if deadline is not None:
            rem = deadline - self._clock()
            if rem <= 0:
                raise DeadlineExceededError(f"Deadline exceeded waiting for host slot {host}")
            try:
                await asyncio.wait_for(bucket.semaphore.acquire(), timeout=rem)
            except TimeoutError as exc:
                raise DeadlineExceededError(
                    f"Deadline exceeded acquiring per-host concurrency slot for {host}"
                ) from exc
        else:
            await bucket.semaphore.acquire()

        try:
            if self.requests_per_second > 0.0:
                async with bucket.lock:
                    now = self._clock()
                    elapsed = max(0.0, now - bucket.last_refill)
                    bucket.tokens = min(
                        float(self.burst),
                        bucket.tokens + elapsed * self.requests_per_second,
                    )
                    bucket.last_refill = now
                    if bucket.tokens >= 1.0:
                        bucket.tokens -= 1.0
                        wait_s = 0.0
                    else:
                        needed = 1.0 - bucket.tokens
                        wait_s = needed / self.requests_per_second
                        bucket.tokens -= 1.0  # reserve future slot

                if wait_s > 0.0:
                    if deadline is not None:
                        rem = deadline - self._clock()
                        if wait_s > rem:
                            raise DeadlineExceededError(
                                f"Deadline exceeded waiting for rate limit on {host}"
                            )
                    await asyncio.sleep(wait_s)
            yield
        finally:
            bucket.semaphore.release()


# ---------------------------------------------------------------------------
# AsyncUniversalTransport
# ---------------------------------------------------------------------------


def _is_ip_literal(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


class AsyncUniversalTransport:
    """Hardened pure-stdlib async HTTP/1.1 (+ optional lazy HTTP/2) transport.

    Enforces `NetworkPolicy` (DNS-once IP pinning, SSRF/CIDR/IPv6 transition firewall,
    CRLF/header validation, ACTION_DENY/SECRET_DENY, same-origin redirects preserving
    `?query`), streaming `max_response_bytes` cap inside `reader.read()`, single
    monotonic wall-clock `deadline`, byte-exact `_dechunk_bytes` + bomb-safe
    `_decompress_bytes`, multi-encoding cascade, `SecretScrubber`, fail-closed
    `ChallengeDetector`, and `CookieJar`.
    """

    def __init__(
        self,
        target: PinnedTarget | str | None = None,
        *,
        policy: NetworkPolicy | None = None,
        scrubber: SecretScrubber | None = None,
        cookie_jar: CookieJar | None = None,
        connect_timeout_s: float = 10.0,
        default_deadline_s: float = 30.0,
        max_response_bytes: int = 10 * 1024 * 1024,
        max_header_bytes: int = 128 * 1024,
        verify_tls: bool = True,
        insecure_tls: bool = False,
        cafile: str | None = None,
        pinned_spki_sha256: str | None = None,
        http_version: str = "1.1",
        enable_h2: bool = True,
        use_httpx_h2: bool = False,
        user_agent: str = "UniversalWebDriver/1.0",
        accept: str = "*/*",
        default_charset: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.policy = policy if policy is not None else NetworkPolicy()
        self.scrubber = scrubber if scrubber is not None else SecretScrubber()
        self.cookie_jar = cookie_jar if cookie_jar is not None else CookieJar(self.scrubber)
        self.cookie_jar.attach_scrubber(self.scrubber)

        if target is None:
            self.default_target: PinnedTarget | None = None
        elif isinstance(target, PinnedTarget):
            self.default_target = target
        else:
            self.default_target = self.policy.resolve_and_pin(target)

        self.connect_timeout_s = float(connect_timeout_s)
        self.default_deadline_s = float(default_deadline_s)
        self.max_response_bytes = int(max_response_bytes)
        self.max_header_bytes = int(max_header_bytes)
        self.verify_tls = bool(verify_tls)
        self.insecure_tls = bool(insecure_tls)
        self.cafile = cafile
        self.pinned_spki_sha256 = (
            pinned_spki_sha256.strip().lower() if pinned_spki_sha256 else None
        )
        self.http_version = str(http_version)
        self.enable_h2 = bool(enable_h2)
        self.use_httpx_h2 = bool(use_httpx_h2)
        self.user_agent = user_agent
        self.accept = accept
        self.default_charset = default_charset
        self.extra_headers = dict(extra_headers or {})
        self._closed = False

        if self.insecure_tls or not self.verify_tls:
            warnings.warn(
                "AsyncUniversalTransport: insecure_tls enabled; TLS certificate verification is disabled.",
                UserWarning,
                stacklevel=2,
            )

    async def close(self) -> None:
        """Mark transport closed (per-request connections are closed on completion)."""
        self._closed = True

    async def __aenter__(self) -> AsyncUniversalTransport:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    @staticmethod
    def _remaining(deadline: float, phase: str) -> float:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise DeadlineExceededError(f"Request wall-clock deadline exceeded during {phase}")
        return rem

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self.insecure_tls or not self.verify_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = ssl.create_default_context(cafile=self.cafile)
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED

        alpn = ["h2", "http/1.1"] if (self.enable_h2 and h2_available()) else ["http/1.1"]
        try:
            ctx.set_alpn_protocols(alpn)
        except (NotImplementedError, ssl.SSLError):
            pass
        return ctx

    async def _resolve_target_and_path(
        self,
        path_or_url: str,
        explicit_target: PinnedTarget | str | None,
    ) -> tuple[PinnedTarget, str]:
        if explicit_target is not None:
            if isinstance(explicit_target, PinnedTarget):
                pinned = explicit_target
            else:
                pinned = await self._pin_url_async(explicit_target)
            return pinned, path_or_url or "/"

        raw = path_or_url or "/"
        if "://" in raw:
            parsed = urllib.parse.urlsplit(raw)
            pinned = await self._pin_url_async(raw)
            req_path = parsed.path or "/"
            if not req_path.startswith("/"):
                req_path = "/" + req_path
            if parsed.query:
                req_path = f"{req_path}?{parsed.query}"
            return pinned, req_path

        if self.default_target is None:
            raise SSRFBlockedError(
                "AsyncUniversalTransport requires either a default target or a full URL"
            )
        return self.default_target, raw

    async def _pin_url_async(self, url_or_host: str) -> PinnedTarget:
        parsed = urllib.parse.urlsplit(url_or_host)
        host = parsed.hostname or url_or_host
        if _is_ip_literal(host):
            # Fast-path: pure CPU IP/CIDR/port validation without threadpool hop
            return self.policy.resolve_and_pin(url_or_host)
        return await asyncio.to_thread(self.policy.resolve_and_pin, url_or_host)

    @staticmethod
    def _prepare_path(
        path: str, params: dict[str, Any] | list[tuple[str, Any]] | None
    ) -> str:
        clean = path or "/"
        if not clean.startswith("/"):
            clean = "/" + clean
        if params:
            qs = urllib.parse.urlencode(params, doseq=True)
            if qs:
                sep = "&" if "?" in clean else "?"
                clean = f"{clean}{sep}{qs}"
        return clean

    @staticmethod
    def _encode_body(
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
            return encode_multipart(fields=multipart, charset=charset or "utf-8")
        if data is None:
            return b"", None
        if isinstance(data, (bytes, bytearray)):
            return bytes(data), None
        if isinstance(data, str):
            cs = charset or "utf-8"
            return data.encode(cs), f"text/plain; charset={cs}"
        if isinstance(data, (dict, list)):
            return encode_form(data, charset=charset or "utf-8")
        raise TypeError(f"Unsupported request body type: {type(data).__name__}")

    def _build_headers(
        self,
        target: PinnedTarget,
        req_path: str,
        extra: dict[str, str] | None,
        body_bytes: bytes,
        inferred_ctype: str | None,
        method: str,
    ) -> list[tuple[str, str]]:
        merged: dict[str, tuple[str, str]] = {}

        def _set(k: str, v: str, *, overwrite: bool = True) -> None:
            kl = k.lower()
            if overwrite or kl not in merged:
                merged[kl] = (k, v)

        _set("Host", target.host_header)
        _set("User-Agent", self.user_agent)
        _set("Accept", self.accept)
        _set("Accept-Encoding", "gzip, deflate")
        _set("Connection", "close")

        for k, v in self.extra_headers.items():
            _set(k, v)

        cookie_hdr = self.cookie_jar.header_for(
            target.host, req_path, secure=(target.scheme == "https")
        )
        if cookie_hdr:
            _set("Cookie", cookie_hdr)

        if inferred_ctype is not None:
            _set("Content-Type", inferred_ctype, overwrite=False)

        if extra:
            for k, v in extra.items():
                _set(k, v, overwrite=True)

        if body_bytes or method in ("POST", "PUT", "PATCH"):
            _set("Content-Length", str(len(body_bytes)), overwrite=False)

        validated: list[tuple[str, str]] = []
        for orig_k, val in merged.values():
            self.policy.validate_header(orig_k, val)
            validated.append((orig_k, val))
        return validated

    async def _read_bounded(
        self,
        reader: asyncio.StreamReader,
        n: int,
        deadline: float,
        phase: str,
    ) -> bytes:
        rem = self._remaining(deadline, phase)
        try:
            return await asyncio.wait_for(reader.read(n), timeout=rem)
        except TimeoutError as exc:
            raise DeadlineExceededError(
                f"Request wall-clock deadline exceeded during {phase}"
            ) from exc

    async def _read_headers_bounded(
        self,
        reader: asyncio.StreamReader,
        deadline: float,
        total_counter: list[int],
    ) -> tuple[bytes, bytearray]:
        buf = bytearray()
        sep_idx = -1
        sep_len = 0
        while True:
            idx_crlf = buf.find(b"\r\n\r\n")
            if idx_crlf >= 0:
                sep_idx = idx_crlf
                sep_len = 4
                break
            idx_lf = buf.find(b"\n\n")
            if idx_lf >= 0:
                sep_idx = idx_lf
                sep_len = 2
                break
            if len(buf) > self.max_header_bytes:
                raise ResponseTooLargeError(
                    f"Response headers exceed max_header_bytes ({self.max_header_bytes})"
                )
            chunk = await self._read_bounded(reader, 16384, deadline, "recv-headers")
            if not chunk:
                # EOF before header terminator (possible HTTP/0.9 or truncated)
                return b"", buf
            total_counter[0] += len(chunk)
            if total_counter[0] > self.max_response_bytes + self.max_header_bytes:
                raise ResponseTooLargeError(
                    f"Response exceeds max_response_bytes ({self.max_response_bytes})"
                )
            buf.extend(chunk)
        header_block = bytes(buf[:sep_idx])
        remainder = bytearray(buf[sep_idx + sep_len :])
        if len(remainder) > self.max_response_bytes:
            raise ResponseTooLargeError(
                f"Response body exceeds max_response_bytes ({self.max_response_bytes})"
            )
        return header_block, remainder

    async def _read_exact_bounded(
        self,
        reader: asyncio.StreamReader,
        target_len: int,
        existing: bytearray,
        deadline: float,
    ) -> bytes:
        if target_len > self.max_response_bytes:
            raise ResponseTooLargeError(
                f"Content-Length ({target_len}) exceeds max_response_bytes ({self.max_response_bytes})"
            )
        if len(existing) >= target_len:
            return bytes(existing[:target_len])
        while len(existing) < target_len:
            want = min(65536, target_len - len(existing))
            chunk = await self._read_bounded(reader, want, deadline, "recv-body")
            if not chunk:
                break
            existing.extend(chunk)
            if len(existing) > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Response body exceeds max_response_bytes ({self.max_response_bytes})"
                )
        return bytes(existing[:target_len])

    async def _read_until_eof_bounded(
        self,
        reader: asyncio.StreamReader,
        existing: bytearray,
        deadline: float,
    ) -> bytes:
        if len(existing) > self.max_response_bytes:
            raise ResponseTooLargeError(
                f"Response body exceeds max_response_bytes ({self.max_response_bytes})"
            )
        while True:
            chunk = await self._read_bounded(reader, 65536, deadline, "recv-eof")
            if not chunk:
                break
            existing.extend(chunk)
            if len(existing) > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Response body exceeds max_response_bytes ({self.max_response_bytes})"
                )
        return bytes(existing)

    async def _read_chunked_bounded(
        self,
        reader: asyncio.StreamReader,
        existing: bytearray,
        deadline: float,
    ) -> bytes:
        # Read raw chunked framing up to terminator `0\r\n\r\n` with strict cap,
        # then validate & decode with byte-exact `_dechunk_bytes`.
        raw_cap = self.max_response_bytes + min(self.max_response_bytes, 65536) + 1024
        pos = 0
        decoded_estimate = 0
        while True:
            # Ensure we have a chunk-size line
            while True:
                crlf = existing.find(b"\r\n", pos)
                sep_len = 2
                if crlf < 0:
                    lf = existing.find(b"\n", pos)
                    if lf >= 0:
                        crlf = lf
                        sep_len = 1
                if crlf >= 0:
                    break
                chunk = await self._read_bounded(reader, 16384, deadline, "recv-chunk-hdr")
                if not chunk:
                    raise TransportError("Truncated chunked stream: missing chunk-size line")
                existing.extend(chunk)
                if len(existing) > raw_cap:
                    raise ResponseTooLargeError(
                        f"Chunked stream exceeds max_response_bytes ({self.max_response_bytes})"
                    )

            size_part = bytes(existing[pos:crlf]).split(b";", 1)[0].strip(b" \t")
            if not _CHUNK_SIZE_RE.fullmatch(size_part):
                raise TransportError(
                    f"Invalid chunked transfer size token: {size_part[:32]!r}"
                )
            chunk_size = int(size_part, 16)
            data_start = crlf + sep_len
            if chunk_size == 0:
                # Consume trailing CRLF (or trailer headers ending in CRLFCRLF) cleanly
                while True:
                    tail = existing[data_start:]
                    if tail.startswith(b"\r\n") or tail.startswith(b"\n"):
                        break
                    if b"\r\n\r\n" in tail or b"\n\n" in tail:
                        break
                    chunk = await self._read_bounded(
                        reader, 16384, deadline, "recv-chunk-trailer"
                    )
                    if not chunk:
                        break
                    existing.extend(chunk)
                    if len(existing) > raw_cap:
                        raise ResponseTooLargeError(
                            f"Chunked stream exceeds max_response_bytes ({self.max_response_bytes})"
                        )
                break
            decoded_estimate += chunk_size
            if decoded_estimate > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Chunked response exceeds max_response_bytes ({self.max_response_bytes})"
                )
            need_end = data_start + chunk_size + 2
            while len(existing) < need_end:
                chunk = await self._read_bounded(
                    reader,
                    min(65536, need_end - len(existing)),
                    deadline,
                    "recv-chunk-data",
                )
                if not chunk:
                    if len(existing) >= data_start + chunk_size + 1 and existing[
                        data_start + chunk_size : data_start + chunk_size + 1
                    ] == b"\n":
                        break
                    raise TransportError("Truncated chunk payload in chunked stream")
                existing.extend(chunk)
                if len(existing) > raw_cap:
                    raise ResponseTooLargeError(
                        f"Chunked stream exceeds max_response_bytes ({self.max_response_bytes})"
                    )
            if existing[data_start + chunk_size : data_start + chunk_size + 2] == b"\r\n":
                pos = data_start + chunk_size + 2
            elif existing[data_start + chunk_size : data_start + chunk_size + 1] == b"\n":
                pos = data_start + chunk_size + 1
            else:
                raise TransportError("Malformed chunked stream: missing CRLF after chunk payload")

        return _dechunk_bytes(bytes(existing), self.max_response_bytes)

    async def _exchange_h2(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: PinnedTarget,
        method: str,
        req_path: str,
        req_headers: list[tuple[str, str]],
        body_bytes: bytes,
        deadline: float,
        t0: float,
        charset: str | None,
    ) -> HttpResponse:
        """Lazy HTTP/2 exchange over the pinned TLS stream when `h2` is installed."""
        import h2.config  # type: ignore[import-not-found]
        import h2.connection  # type: ignore[import-not-found]
        import h2.events  # type: ignore[import-not-found]

        cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        writer.write(conn.data_to_send())

        h2_headers: list[tuple[str, str]] = [
            (":method", method),
            (":scheme", target.scheme),
            (":authority", target.host_header),
            (":path", req_path),
        ]
        for k, v in req_headers:
            kl = k.lower()
            if kl in ("host", "connection", "transfer-encoding", "keep-alive", "upgrade"):
                continue
            h2_headers.append((kl, v))

        stream_id = 1
        conn.send_headers(stream_id, h2_headers, end_stream=(not body_bytes))
        if body_bytes:
            conn.send_data(stream_id, body_bytes, end_stream=True)
        writer.write(conn.data_to_send())
        await asyncio.wait_for(writer.drain(), timeout=self._remaining(deadline, "h2-drain"))

        status_code: int | None = None
        headers_dict: dict[str, str] = {}
        set_cookies: list[str] = []
        body_buf = bytearray()
        stream_ended = False

        while not stream_ended:
            data = await self._read_bounded(reader, 65536, deadline, "h2-recv")
            if not data:
                break
            events = conn.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    for hk, hv in event.headers:
                        k_str = hk.decode("latin-1") if isinstance(hk, bytes) else str(hk)
                        v_str = hv.decode("latin-1") if isinstance(hv, bytes) else str(hv)
                        kl = k_str.lower()
                        if kl == ":status":
                            status_code = int(v_str)
                        elif kl == "set-cookie":
                            set_cookies.append(v_str)
                        elif kl in headers_dict:
                            headers_dict[kl] = f"{headers_dict[kl]}, {v_str}"
                        else:
                            headers_dict[kl] = v_str
                elif isinstance(event, h2.events.DataReceived):
                    body_buf.extend(event.data)
                    if len(body_buf) > self.max_response_bytes:
                        raise ResponseTooLargeError(
                            f"HTTP/2 response exceeds max_response_bytes ({self.max_response_bytes})"
                        )
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    stream_ended = True
                elif isinstance(event, h2.events.StreamReset):
                    raise TransportError(f"HTTP/2 stream reset: {event.error_code}")
            outbound = conn.data_to_send()
            if outbound:
                writer.write(outbound)
                await asyncio.wait_for(
                    writer.drain(), timeout=self._remaining(deadline, "h2-ack-drain")
                )

        raw_body = _decompress_bytes(
            bytes(body_buf),
            headers_dict.get("content-encoding", ""),
            self.max_response_bytes,
        )
        text, enc = _decode_bytes(
            raw_body,
            content_type=headers_dict.get("content-type"),
            default_charset=charset or self.default_charset,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return HttpResponse(
            status=status_code,
            reason="",
            headers=headers_dict,
            set_cookies=set_cookies,
            raw_bytes=raw_body,
            text=text,
            encoding=enc,
            url=f"{target.origin}{req_path}",
            elapsed_ms=elapsed_ms,
            http_version="2",
            is_http09=False,
        )

    async def _exchange_once(
        self,
        target: PinnedTarget,
        method: str,
        req_path: str,
        req_headers: list[tuple[str, str]],
        body_bytes: bytes,
        deadline: float,
        charset: str | None,
    ) -> HttpResponse:
        t0 = time.perf_counter()
        is_tls = target.scheme == "https"
        ssl_ctx = self._build_ssl_context() if is_tls else None
        connect_budget = min(self.connect_timeout_s, self._remaining(deadline, "connect"))

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=target.ip,
                    port=target.port,
                    ssl=ssl_ctx,
                    server_hostname=target.host if is_tls else None,
                ),
                timeout=connect_budget,
            )
        except TimeoutError as exc:
            raise DeadlineExceededError(
                f"Timed out connecting to {target.origin}"
            ) from exc
        except OSError as exc:
            raise TransportError(f"Connection failed to {target.origin}: {exc}") from exc

        try:
            selected_alpn: str | None = None
            if is_tls:
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is not None:
                    if self.pinned_spki_sha256:
                        cert_der = ssl_obj.getpeercert(binary_form=True)
                        actual_spki = extract_cert_spki_sha256(cert_der)
                        if not hmac.compare_digest(actual_spki, self.pinned_spki_sha256):
                            raise SecurityPolicyError(
                                f"TLS SPKI pin mismatch for {target.origin}: "
                                f"got {actual_spki[:16]}..., expected {self.pinned_spki_sha256[:16]}..."
                            )
                    try:
                        selected_alpn = ssl_obj.selected_alpn_protocol()
                    except Exception:
                        selected_alpn = None

            if selected_alpn == "h2" and self.enable_h2 and h2_available():
                return await self._exchange_h2(
                    reader,
                    writer,
                    target,
                    method,
                    req_path,
                    req_headers,
                    body_bytes,
                    deadline,
                    t0,
                    charset,
                )

            # Build HTTP/1.1 request wire bytes
            req_lines = [f"{method} {req_path} HTTP/{self.http_version}"]
            for hk, hv in req_headers:
                req_lines.append(f"{hk}: {hv}")
            head_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1")

            writer.write(head_bytes)
            if body_bytes:
                writer.write(body_bytes)
            try:
                await asyncio.wait_for(
                    writer.drain(), timeout=self._remaining(deadline, "send")
                )
            except TimeoutError as exc:
                raise DeadlineExceededError("Timed out sending HTTP request") from exc

            total_counter = [0]
            header_block, remainder = await self._read_headers_bounded(
                reader, deadline, total_counter
            )

            # Handle HTTP/0.9 (no header block / non-HTTP status line)
            if not header_block:
                raw_body = bytes(remainder)
                text, enc = _decode_bytes(
                    raw_body, default_charset=charset or self.default_charset
                )
                return HttpResponse(
                    status=None,
                    reason="HTTP/0.9",
                    headers={},
                    set_cookies=[],
                    raw_bytes=raw_body,
                    text=text,
                    encoding=enc,
                    url=f"{target.origin}{req_path}",
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    http_version="0.9",
                    is_http09=True,
                )

            lines = header_block.replace(b"\r\n", b"\n").split(b"\n")
            status_line = lines[0].strip()
            m_status = _STATUS_LINE_RE.match(status_line)
            if not m_status:
                # Treat as HTTP/0.9 raw body
                combined = bytearray(header_block)
                combined.extend(b"\r\n\r\n")
                combined.extend(remainder)
                raw_body = await self._read_until_eof_bounded(reader, combined, deadline)
                text, enc = _decode_bytes(
                    raw_body, default_charset=charset or self.default_charset
                )
                return HttpResponse(
                    status=None,
                    reason="HTTP/0.9",
                    headers={},
                    set_cookies=[],
                    raw_bytes=raw_body,
                    text=text,
                    encoding=enc,
                    url=f"{target.origin}{req_path}",
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    http_version="0.9",
                    is_http09=True,
                )

            http_ver = m_status.group(1).decode("ascii", errors="replace")
            status_code = int(m_status.group(2))
            reason = (m_status.group(3) or b"").decode("latin-1", errors="replace").strip()

            headers_dict: dict[str, str] = {}
            set_cookies: list[str] = []
            content_lengths: list[str] = []
            transfer_encodings: list[str] = []
            for raw_line in lines[1:]:
                if not raw_line or b":" not in raw_line:
                    continue
                k_b, _, v_b = raw_line.partition(b":")
                kl = k_b.decode("latin-1", errors="replace").strip().lower()
                vs = v_b.decode("latin-1", errors="replace").strip()
                if kl == "set-cookie":
                    set_cookies.append(vs)
                else:
                    if kl == "content-length":
                        for part in vs.split(","):
                            content_lengths.append(part.strip())
                    elif kl == "transfer-encoding":
                        transfer_encodings.append(vs)
                    if kl in headers_dict:
                        headers_dict[kl] = f"{headers_dict[kl]}, {vs}"
                    else:
                        headers_dict[kl] = vs

            # RFC 7230 §3.3.3: reject CL+TE ambiguity and conflicting duplicate Content-Length headers
            if transfer_encodings and content_lengths:
                raise TransportError(
                    "Ambiguous HTTP framing: response contains both Transfer-Encoding and Content-Length"
                )
            if len(content_lengths) > 1 and len(set(content_lengths)) > 1:
                raise TransportError(
                    f"Conflicting duplicate Content-Length headers: {content_lengths!r}"
                )

            # Read response body according to RFC 7230 framing rules
            no_body = method == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200)
            if no_body:
                raw_body = b""
            else:
                te_tokens = [
                    tok.strip().lower()
                    for te_val in transfer_encodings
                    for tok in te_val.split(",")
                    if tok.strip()
                ]
                cl_raw = content_lengths[0] if content_lengths else None
                if "chunked" in te_tokens:
                    raw_body = await self._read_chunked_bounded(reader, remainder, deadline)
                elif cl_raw is not None:
                    try:
                        cl_val = int(cl_raw)
                        if cl_val < 0:
                            raise ValueError("negative content-length")
                    except ValueError as exc:
                        raise TransportError(f"Invalid Content-Length: {cl_raw!r}") from exc
                    raw_body = await self._read_exact_bounded(
                        reader, cl_val, remainder, deadline
                    )
                else:
                    raw_body = await self._read_until_eof_bounded(reader, remainder, deadline)

            raw_body = _decompress_bytes(
                raw_body,
                headers_dict.get("content-encoding", ""),
                self.max_response_bytes,
            )
            text, enc = _decode_bytes(
                raw_body,
                content_type=headers_dict.get("content-type"),
                default_charset=charset or self.default_charset,
            )
            return HttpResponse(
                status=status_code,
                reason=reason,
                headers=headers_dict,
                set_cookies=set_cookies,
                raw_bytes=raw_body,
                text=text,
                encoding=enc,
                url=f"{target.origin}{req_path}",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                http_version=http_ver,
                is_http09=False,
            )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def request(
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
        target: PinnedTarget | str | None = None,
    ) -> HttpResponse:
        """Execute an async HTTP request with full security & resource bounds."""
        if self._closed:
            raise TransportError("AsyncUniversalTransport is closed")

        cur_method = method.strip().upper()
        deadline = time.monotonic() + float(
            deadline_s if deadline_s is not None else self.default_deadline_s
        )
        cur_target, raw_path = await self._resolve_target_and_path(path, target)
        cur_path = self._prepare_path(raw_path, params)
        body_bytes, inferred_ctype = self._encode_body(data, json_body, multipart, charset)

        redirects_followed = 0
        while True:
            self._remaining(deadline, "pre-request")
            self.policy.check_request_path(cur_method, cur_path, allow_action=allow_action)
            req_headers = self._build_headers(
                cur_target, cur_path, headers, body_bytes, inferred_ctype, cur_method
            )

            resp = await self._exchange_once(
                cur_target, cur_method, cur_path, req_headers, body_bytes, deadline, charset
            )

            if resp.set_cookies:
                self.cookie_jar.ingest_set_cookies(resp.set_cookies, cur_target.host, cur_path)

            if check_challenge:
                ChallengeDetector.assert_no_challenge(
                    resp.status, resp.headers, resp.text, url=resp.url
                )

            if (
                follow_redirects
                and resp.status in (301, 302, 303, 307, 308)
                and resp.headers.get("location")
            ):
                if redirects_followed >= self.policy.max_redirects:
                    raise TransportError(
                        f"Exceeded max_redirects ({self.policy.max_redirects}) at {resp.url}"
                    )
                loc = resp.headers["location"]
                cur_target, cur_path = self.policy.validate_redirect(
                    cur_target, loc, base_path=cur_path
                )
                redirects_followed += 1
                if resp.status == 303 or (resp.status in (301, 302) and cur_method == "POST"):
                    cur_method = "GET"
                    body_bytes = b""
                    inferred_ctype = None
                continue

            return resp

    async def get(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return await self.request("GET", path, **kwargs)

    async def post(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return await self.request("POST", path, **kwargs)

    async def put(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return await self.request("PUT", path, **kwargs)

    async def delete(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return await self.request("DELETE", path, **kwargs)

    async def head(self, path: str = "/", **kwargs: Any) -> HttpResponse:
        return await self.request("HEAD", path, **kwargs)


# ---------------------------------------------------------------------------
# Async Fleet Runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FleetTask:
    """Single HTTP task for concurrent execution in AsyncFleetRunner."""

    task_id: str
    url: str
    method: str = "GET"
    headers: dict[str, str] | None = None
    params: dict[str, Any] | list[tuple[str, Any]] | None = None
    data: Any | None = None
    json_body: Any | None = None
    deadline_s: float | None = None
    allow_action: bool = False
    check_challenge: bool = True
    follow_redirects: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class FleetResult:
    """Outcome of a single FleetTask execution."""

    task_id: str
    url: str
    ok: bool
    status: int | None = None
    response: HttpResponse | None = None
    error: str | None = None
    error_type: str | None = None
    latency_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FleetSummary:
    """Aggregate telemetry across a completed AsyncFleetRunner batch."""

    total_tasks: int
    ok_count: int
    error_count: int
    total_s: float
    req_per_sec: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    min_latency_ms: float
    max_latency_ms: float
    error_counts_by_type: dict[str, int]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_vals[lo]
    frac = rank - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _extract_host_and_origin(
    url: str, default_target: PinnedTarget | None
) -> tuple[str, str]:
    if "://" in url:
        parsed = urllib.parse.urlsplit(url)
        scheme = (parsed.scheme or "http").lower()
        host = (parsed.hostname or "").lower()
        try:
            port = parsed.port
        except ValueError:
            port = None
        default_port = 443 if scheme == "https" else 80
        eff_port = port if port is not None else default_port
        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        origin = (
            f"{scheme}://{host_fmt}"
            if eff_port == default_port
            else f"{scheme}://{host_fmt}:{eff_port}"
        )
        return host, origin
    if default_target is not None:
        return default_target.host.lower(), default_target.origin.lower()
    return "unknown", "unknown"


class AsyncFleetRunner:
    """Runs 10s-1000s of FleetTasks concurrently with bounded backpressure."""

    def __init__(
        self,
        transport: AsyncUniversalTransport,
        *,
        max_concurrency: int = 32,
        rate_limiter: AsyncRateLimiter | None = None,
        circuit_breaker: AsyncCircuitBreaker | None = None,
        queue_maxsize: int = 0,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        self.transport = transport
        self.max_concurrency = int(max_concurrency)
        self.rate_limiter = rate_limiter
        self.circuit_breaker = circuit_breaker
        self.queue_maxsize = (
            int(queue_maxsize) if queue_maxsize > 0 else max(self.max_concurrency * 2, 16)
        )

    async def _execute_one(
        self,
        task: FleetTask,
        global_sem: asyncio.Semaphore,
    ) -> FleetResult:
        t0 = time.monotonic()
        t_perf = time.perf_counter()
        host, origin = _extract_host_and_origin(
            task.url, getattr(self.transport, "default_target", None)
        )
        deadline = (
            t0 + float(task.deadline_s)
            if task.deadline_s is not None
            else t0 + self.transport.default_deadline_s
        )

        async with global_sem:
            cb_entered = False
            cb_settled = False
            try:
                if self.circuit_breaker is not None:
                    await self.circuit_breaker.before_request(origin)
                    cb_entered = True

                if self.rate_limiter is not None:
                    async with self.rate_limiter.acquire(host, deadline=deadline):
                        rem = max(0.001, deadline - time.monotonic())
                        resp = await self.transport.request(
                            task.method,
                            task.url,
                            headers=task.headers,
                            params=task.params,
                            data=task.data,
                            json_body=task.json_body,
                            deadline_s=rem,
                            allow_action=task.allow_action,
                            check_challenge=task.check_challenge,
                            follow_redirects=task.follow_redirects,
                        )
                else:
                    rem = max(0.001, deadline - time.monotonic())
                    resp = await self.transport.request(
                        task.method,
                        task.url,
                        headers=task.headers,
                        params=task.params,
                        data=task.data,
                        json_body=task.json_body,
                        deadline_s=rem,
                        allow_action=task.allow_action,
                        check_challenge=task.check_challenge,
                        follow_redirects=task.follow_redirects,
                    )

                if self.circuit_breaker is not None:
                    if resp.status is not None and resp.status >= 500:
                        await self.circuit_breaker.record_failure(origin)
                    else:
                        await self.circuit_breaker.record_success(origin)
                    cb_settled = True

                latency_ms = (time.perf_counter() - t_perf) * 1000.0
                return FleetResult(
                    task_id=task.task_id,
                    url=task.url,
                    ok=True,
                    status=resp.status,
                    response=resp,
                    latency_ms=latency_ms,
                    metadata=dict(task.metadata),
                )
            except Exception as exc:
                if self.circuit_breaker is not None and not isinstance(
                    exc, (CircuitOpenError, SecurityPolicyError)
                ):
                    await self.circuit_breaker.record_failure(origin)
                    cb_settled = True
                latency_ms = (time.perf_counter() - t_perf) * 1000.0
                err_msg = self.transport.scrubber.scrub_text(str(exc))
                return FleetResult(
                    task_id=task.task_id,
                    url=task.url,
                    ok=False,
                    error=err_msg,
                    error_type=type(exc).__name__,
                    latency_ms=latency_ms,
                    metadata=dict(task.metadata),
                )
            finally:
                if self.circuit_breaker is not None and cb_entered and not cb_settled:
                    self.circuit_breaker.release_probe_nowait(origin)

    async def iter_results(
        self, tasks: Iterable[FleetTask]
    ) -> AsyncIterator[FleetResult]:
        """Stream FleetResult objects as tasks complete under bounded queue backpressure."""
        work_q: asyncio.Queue[FleetTask | None] = asyncio.Queue(maxsize=self.queue_maxsize)
        out_q: asyncio.Queue[FleetResult | None] = asyncio.Queue(maxsize=self.queue_maxsize)
        global_sem = asyncio.Semaphore(self.max_concurrency)
        num_workers = self.max_concurrency
        producer_exc: list[BaseException] = []

        async def _producer() -> None:
            try:
                for item in tasks:
                    await work_q.put(item)
            except BaseException as exc:
                producer_exc.append(exc)
            finally:
                for _ in range(num_workers):
                    await work_q.put(None)

        async def _worker() -> None:
            try:
                while True:
                    item = await work_q.get()
                    if item is None:
                        work_q.task_done()
                        return
                    try:
                        res = await self._execute_one(item, global_sem)
                        await out_q.put(res)
                    finally:
                        work_q.task_done()
            finally:
                await out_q.put(None)

        prod_task = asyncio.create_task(_producer())
        worker_tasks = [asyncio.create_task(_worker()) for _ in range(num_workers)]

        finished_workers = 0
        try:
            while finished_workers < num_workers:
                res = await out_q.get()
                if res is None:
                    finished_workers += 1
                    continue
                yield res
            if producer_exc:
                raise producer_exc[0]
        finally:
            prod_task.cancel()
            for wt in worker_tasks:
                wt.cancel()
            await asyncio.gather(prod_task, *worker_tasks, return_exceptions=True)

    async def run(
        self, tasks: Iterable[FleetTask]
    ) -> tuple[list[FleetResult], FleetSummary]:
        """Execute all tasks concurrently and return `(results, summary)`."""
        t0 = time.perf_counter()
        results: list[FleetResult] = []
        async for res in self.iter_results(tasks):
            results.append(res)
        total_s = max(1e-9, time.perf_counter() - t0)

        latencies = sorted(r.latency_ms for r in results)
        ok_count = sum(1 for r in results if r.ok)
        error_count = len(results) - ok_count
        err_counter: Counter[str] = Counter(
            r.error_type or "UnknownError" for r in results if not r.ok
        )

        summary = FleetSummary(
            total_tasks=len(results),
            ok_count=ok_count,
            error_count=error_count,
            total_s=total_s,
            req_per_sec=len(results) / total_s if results else 0.0,
            p50_latency_ms=_percentile(latencies, 50.0),
            p95_latency_ms=_percentile(latencies, 95.0),
            p99_latency_ms=_percentile(latencies, 99.0),
            min_latency_ms=latencies[0] if latencies else 0.0,
            max_latency_ms=latencies[-1] if latencies else 0.0,
            error_counts_by_type=dict(err_counter),
        )
        return results, summary
