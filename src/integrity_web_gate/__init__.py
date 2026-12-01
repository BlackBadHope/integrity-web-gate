"""Integrity Web Gate — Safe 3-Tier Web Driver & Execution Firewall MCP (`integrity_web_gate`).

100% Python 3.11+ stdlib core transport, security policy, authentication,
declarative recipes, async fleet engine, human handoff, and stdio MCP server.
"""
from __future__ import annotations

__version__ = "0.1.0"

from .async_engine import AsyncFleetRunner, AsyncUniversalTransport, FleetTask
from .auth import (
    AUTH_REGISTRY,
    AuthContext,
    AuthStrategy,
    BasicAuth,
    BearerAuth,
    Des1228FormAuth,
    DigestAuth,
    FormCsrfAuth,
    NoAuth,
    RomPagerCookieBasicAuth,
    RsaGambitAuth,
    build_digest_authorization,
    get_auth_strategy,
    parse_rsa_spki,
    rsa_pkcs1_v15_encrypt_b64,
)
from .security import (
    DEFAULT_ACTION_DENY,
    DEFAULT_FOLLOW_DENY,
    DEFAULT_SECRET_DENY,
    ChallengeBlockedError,
    ChallengeDetector,
    DeviceLock,
    GoRequiredError,
    GoVerifier,
    LockoutBlockedError,
    LockoutBreaker,
    NetworkPolicy,
    PathJail,
    PathJailError,
    PinnedTarget,
    SecretScrubber,
    SecurityPolicyError,
    SSRFBlockedError,
)
from .browser_adapter import BrowserEscalationAdapter, BrowserPolicyBlockedError, playwright_available
from .engine import PreimageDriftError, SwissArmyDriver, WriteApplyError, WriteGuardError
from .human_handoff import HandoffOutcome, HumanHandoffCoordinator, SessionRecord, SessionStore
from .mcp_server import WebDriverMcpServer
from .parsers import DomExtractor, JsonPathExtractor, JsLiteralParser, SchemaValidator
from .recipe_learner import RecipeLearner
from .recipes import DriverRecipe, RecipeValidationError, UniversalDriverRegistry
from .telemetry import TelemetryLogger
from .transport import (
    AuthRejectedError,
    CassetteRecorder,
    CassetteReplayTransport,
    CookieJar,
    DeadlineExceededError,
    HttpResponse,
    ResponseTooLargeError,
    TransportError,
    UniversalTransport,
    _dechunk_bytes,
    encode_form,
    encode_graphql,
    encode_json,
    encode_multipart,
    extract_cert_spki_sha256,
)

__all__ = [
    # security
    "SecurityPolicyError",
    "SSRFBlockedError",
    "ChallengeBlockedError",
    "LockoutBlockedError",
    "PathJailError",
    "GoRequiredError",
    "PinnedTarget",
    "NetworkPolicy",
    "SecretScrubber",
    "ChallengeDetector",
    "PathJail",
    "DeviceLock",
    "LockoutBreaker",
    "GoVerifier",
    "DEFAULT_ACTION_DENY",
    "DEFAULT_SECRET_DENY",
    "DEFAULT_FOLLOW_DENY",
    # transport
    "TransportError",
    "DeadlineExceededError",
    "ResponseTooLargeError",
    "AuthRejectedError",
    "HttpResponse",
    "CookieJar",
    "UniversalTransport",
    "CassetteRecorder",
    "CassetteReplayTransport",
    "_dechunk_bytes",
    "encode_form",
    "encode_json",
    "encode_graphql",
    "encode_multipart",
    "extract_cert_spki_sha256",
    # auth
    "AuthContext",
    "AuthStrategy",
    "NoAuth",
    "BasicAuth",
    "DigestAuth",
    "BearerAuth",
    "FormCsrfAuth",
    "RsaGambitAuth",
    "RomPagerCookieBasicAuth",
    "Des1228FormAuth",
    "AUTH_REGISTRY",
    "get_auth_strategy",
    "parse_rsa_spki",
    "rsa_pkcs1_v15_encrypt_b64",
    "build_digest_authorization",
    # telemetry
    "TelemetryLogger",
    # high-level engine, recipes, async, browser, handoff, learner
    "__version__",
    "SwissArmyDriver",
    "WriteGuardError",
    "PreimageDriftError",
    "WriteApplyError",
    "DriverRecipe",
    "RecipeValidationError",
    "UniversalDriverRegistry",
    "DomExtractor",
    "JsonPathExtractor",
    "JsLiteralParser",
    "SchemaValidator",
    "BrowserEscalationAdapter",
    "BrowserPolicyBlockedError",
    "playwright_available",
    "AsyncUniversalTransport",
    "AsyncFleetRunner",
    "FleetTask",
    "HumanHandoffCoordinator",
    "SessionStore",
    "SessionRecord",
    "HandoffOutcome",
    "RecipeLearner",
    "WebDriverMcpServer",
]
