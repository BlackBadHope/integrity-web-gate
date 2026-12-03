"""Comprehensive unit tests for Wave A + Colab B3 security hardening.

Covers:
  - Percent-encoded PathJail traversal (single/double/nested, protected dirs, Win32 reserved, >10 rounds fail-closed)
  - SecretScrubber YAML unquoted/quoted/list items, Base64-JSON secrets, percent-encoded registered secrets, bytes parity
  - SSRF hardening (IPv4-mapped IPv6, loopback, cloud metadata, non-canonical hex/octal/decimal IPv4, scheme downgrade)
  - ReDoS AST validator (validate_safe_regex)
  - GoVerifier & WebDriverMcpServer strict default binding
  - AsyncCircuitBreaker half-open probe release & TTL recovery
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC = _REPO_ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from integrity_web_gate.async_engine import AsyncCircuitBreaker, CircuitOpenError  # noqa: E402
from integrity_web_gate.mcp_server import WebDriverMcpServer  # noqa: E402
from integrity_web_gate.security import (  # noqa: E402
    GoRequiredError,
    GoVerifier,
    NetworkPolicy,
    PathJail,
    PathJailError,
    PinnedTarget,
    SecretScrubber,
    SSRFBlockedError,
    validate_safe_regex,
)

# ---------------------------------------------------------------------------
# PathJail B3 percent-encoding & fail-closed tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "malicious_part",
    [
        "%2e%2e/secret.txt",
        "%2e%2e%2fsecret.txt",
        "%2e%2e%5csecret.txt",
        "%252e%252e%252fsecret.txt",
        "%25252e%25252e%25252fetc/passwd",
        "sub/%2e%2e/%2e%2e/outside.json",
        "%2egit/config",
        "%252essh/id_rsa",
        "%43%3a%5cWindows%5csystem.ini",
        "%2fetc%2fpasswd",
        "%5c%5cserver%5cshare",
        "CON%2etxt",
        "%4e%55%4c.json",
        "bad%00name.json",
    ],
)
def test_path_jail_blocks_percent_encoded_traversals(tmp_path: Path, malicious_part: str) -> None:
    with pytest.raises(PathJailError):
        PathJail.safe_join(tmp_path, malicious_part)


def test_path_jail_fails_closed_past_10_encoding_rounds(tmp_path: Path) -> None:
    # 11 rounds of percent-encoding a dot ('.' -> '%2e' -> '%252e' -> ...)
    encoded = "."
    for _ in range(11):
        encoded = encoded.replace("%", "%25").replace(".", "%2e")
    with pytest.raises(PathJailError, match="Excessive nested percent-encoding"):
        PathJail.safe_join(tmp_path, f"file_{encoded}.json")


def test_path_jail_allows_clean_relative_join(tmp_path: Path) -> None:
    joined = PathJail.safe_join(tmp_path, "reports", "capture_01.json")
    assert joined.is_relative_to(tmp_path.resolve())
    assert joined.name == "capture_01.json"


# ---------------------------------------------------------------------------
# SecretScrubber B3 YAML / quoted / list / Base64-JSON / bytes parity tests
# ---------------------------------------------------------------------------


def test_secret_scrubber_yaml_unquoted_quoted_and_list_items() -> None:
    scrubber = SecretScrubber()
    yaml_payload = (
        "service: demo\n"
        "password: plain_secret_val\n"
        'api_key: "double quoted \\"secret\\" val"\n'
        "token: 'single ''quoted'' secret'\n"
        "items:\n"
        "  - secret: list_item_secret\n"
        "  - access_token: \"quoted_list_tok\"\n"
    )
    scrubbed_str = scrubber.scrub_text(yaml_payload)
    for leak in ("plain_secret_val", "double quoted", "single ''quoted''", "list_item_secret", "quoted_list_tok"):
        assert leak not in scrubbed_str
    assert "service: demo" in scrubbed_str

    # Byte-level parity
    scrubbed_bytes = scrubber.scrub_bytes(yaml_payload.encode("utf-8"))
    for leak_b in (b"plain_secret_val", b"double quoted", b"single ''quoted''", b"list_item_secret", b"quoted_list_tok"):
        assert leak_b not in scrubbed_bytes
    assert b"service: demo" in scrubbed_bytes


def test_secret_scrubber_base64_json_and_bytes_parity() -> None:
    scrubber = SecretScrubber()
    raw_json = json.dumps({"user": "ops", "access_token": "tok_super_secret_99"}).encode("utf-8")
    b64_blob = base64.urlsafe_b64encode(raw_json).decode("ascii").rstrip("=")
    harmless_blob = base64.urlsafe_b64encode(json.dumps({"user": "ops", "role": "viewer"}).encode("utf-8")).decode("ascii")

    text = f"payload={b64_blob} safe={harmless_blob}"
    out_str = scrubber.scrub_text(text)
    assert b64_blob not in out_str
    assert harmless_blob in out_str
    assert "<REDACTED>" in out_str

    out_bytes = scrubber.scrub_bytes(text.encode("utf-8"))
    assert b64_blob.encode("ascii") not in out_bytes
    assert harmless_blob.encode("ascii") in out_bytes
    assert b"<REDACTED>" in out_bytes


def test_secret_scrubber_registered_double_percent_encoded_and_bytes() -> None:
    scrubber = SecretScrubber()
    secret = "p@ss/w#rd!99"
    scrubber.register(secret)

    # Single and double percent-encoded forms (including lowercase hex)
    single_enc = "p%40ss%2fw%23rd%2199"
    double_enc = "p%2540ss%252fw%2523rd%252199"
    sample = f"raw={secret} single={single_enc} double={double_enc}"

    scrubbed = scrubber.scrub_text(sample)
    assert secret not in scrubbed
    assert single_enc not in scrubbed
    assert double_enc not in scrubbed

    scrubbed_b = scrubber.scrub_bytes(sample.encode("utf-8"))
    assert secret.encode() not in scrubbed_b
    assert single_enc.encode() not in scrubbed_b
    assert double_enc.encode() not in scrubbed_b


# ---------------------------------------------------------------------------
# SSRF B3 hardening tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/admin",
        "http://192.168.1.1/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://2130706433/",
        "http://127.1/",
        "http://user:pass@example.com/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/",
    ],
)
def test_ssrf_policy_blocks_dangerous_targets(blocked_url: str) -> None:
    policy = NetworkPolicy(allow_loopback=False, allow_private=False)
    with pytest.raises(SSRFBlockedError):
        policy.resolve_and_pin(blocked_url)


def test_ssrf_policy_blocks_https_to_http_redirect_downgrade() -> None:
    policy = NetworkPolicy(allow_loopback=False, allow_private=False)
    src = PinnedTarget(
        host="api.example.com",
        ip="93.184.216.34",
        port=443,
        scheme="https",
        origin="https://api.example.com",
    )
    with pytest.raises(SSRFBlockedError, match="downgrade"):
        policy.validate_redirect(src, "http://api.example.com/login")


# ---------------------------------------------------------------------------
# ReDoS AST validator, GoVerifier strict defaults, AsyncCircuitBreaker
# ---------------------------------------------------------------------------


def test_validate_safe_regex_blocks_catastrophic_patterns() -> None:
    with pytest.raises(ValueError):
        validate_safe_regex(r"(a+)+$")
    with pytest.raises(ValueError):
        validate_safe_regex(r"\d+\d+$")
    compiled = validate_safe_regex(r"^[a-z0-9_-]{1,32}$")
    assert compiled.fullmatch("safe_slug-1") is not None


def test_go_verifier_and_mcp_strict_defaults(tmp_path: Path) -> None:
    # GoVerifier defaults to strict_binding=True and require_env_go=True
    with pytest.raises(GoRequiredError):
        GoVerifier.verify("GO-UNBOUND-2026-001", env={})

    mcp = WebDriverMcpServer(workspace_root=tmp_path)
    assert mcp.strict_go_binding is True
    assert mcp.require_env_go is True


def test_async_circuit_breaker_releases_probe_and_recovers_on_ttl() -> None:
    now = [100.0]

    async def _exercise() -> None:
        cb = AsyncCircuitBreaker(
            failure_threshold=1,
            recovery_timeout_s=10.0,
            half_open_probe_ttl_s=5.0,
            clock=lambda: now[0],
        )
        await cb.record_failure("https://example.test")
        with pytest.raises(CircuitOpenError):
            await cb.before_request("https://example.test")

        # Advance past recovery timeout -> enters half_open
        now[0] += 11.0
        await cb.before_request("https://example.test")
        # Second concurrent probe blocked while first is in flight
        with pytest.raises(CircuitOpenError):
            await cb.before_request("https://example.test")

        # Synchronous cancellation release allows next probe immediately
        cb.release_probe_nowait("https://example.test")
        await cb.before_request("https://example.test")

        # Past TTL -> stale half-open probe auto-recovers
        now[0] += 6.0
        await cb.before_request("https://example.test")
        await cb.record_success("https://example.test")

    asyncio.run(_exercise())
