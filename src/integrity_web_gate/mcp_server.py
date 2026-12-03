"""Zero-dependency JSON-RPC 2.0 Stdio MCP server for the Universal Swiss-Army Web Driver.

100% Python 3.11+ stdlib only. Implements newline-delimited JSON-RPC 2.0 over
stdin/stdout matching MCP ``2024-11-05`` and ``2025-03-26`` specifications.

Every tool call enforces:
- ``NetworkPolicy`` SSRF / CIDR / DNS-pinning / redirect / CRLF firewall
  (``allow_loopback=False`` by default)
- ``SecretScrubber`` output & error redaction (cookies, tokens, passwords never leak)
- ``ChallengeDetector`` fail-closed anti-bot gate
- ``GoVerifier`` + ``DeviceLock`` + preimage drift check for ``web_apply_write``
- ``PathJail`` filesystem confinement within ``workspace_root``
- Bounded response sizes & fleet scan URL limits (<= 500 URLs)
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import inspect
import json
import sys
import urllib.parse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .engine import SwissArmyDriver
from .parsers import DomExtractor
from .recipes import DriverRecipe, UniversalDriverRegistry
from .security import (
    GoRequiredError,
    GoVerifier,
    NetworkPolicy,
    PathJail,
    PathJailError,
    SecretScrubber,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2024-11-05", "2025-03-26")

MAX_FLEET_URLS = 500
MAX_FETCH_CHARS = 200_000
DEFAULT_FETCH_CHARS = 32_000
MAX_STDIO_LINE_BYTES = 2 * 1024 * 1024  # 2 MiB bounded stdin line cap

_ARTIFACT_SUBDIR = ".webdrv-artifacts"
_BLOCKED_ARTIFACT_NAMES = frozenset(
    {
        ".git",
        ".ssh",
        ".agents",
        ".cursor",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "package.json",
        ".mcp.json",
        ".env",
    }
)
_BLOCKED_ARTIFACT_SUFFIXES = frozenset(
    {".py", ".pyw", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".so", ".js", ".ts"}
)
_ALLOWED_ARTIFACT_SUFFIXES = frozenset({".json", ".jsonl"})

_SENSITIVE_INPUT_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    }
)


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _split_url_target_and_path(url: str, path: str | None = None) -> tuple[str, str]:
    """Split a target URL into (origin, path_with_query)."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")
    raw = url.strip()
    parts = urllib.parse.urlsplit(raw)
    if not parts.scheme or not parts.netloc:
        return raw, path or "/"
    origin = f"{parts.scheme}://{parts.netloc}"
    if path is not None and path != "":
        req_path = path
    else:
        req_path = parts.path or "/"
        if parts.query:
            req_path = f"{req_path}?{parts.query}"
    return origin, req_path


_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "web_probe",
        "description": (
            "Auto-fingerprint a target URL against all declarative recipes and Python drivers "
            "with full SSRF firewall and secret scrubbing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP/HTTPS URL to probe.",
                },
                "recipe": {
                    "type": "string",
                    "description": "Optional specific recipe name to evaluate.",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_fetch",
        "description": (
            "Safe Tier-1 read-only HTTP/HTTPS fetch with multi-encoding, SSRF firewall, "
            "secret scrubbing, and optional HTML-to-Markdown conversion."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP/HTTPS URL.",
                },
                "path": {
                    "type": "string",
                    "description": "Optional relative path/query overriding the URL path.",
                },
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "OPTIONS"],
                    "description": "Read-only HTTP method (default: GET).",
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Optional request headers.",
                },
                "as_markdown": {
                    "type": "boolean",
                    "description": "Convert HTML response to compact GFM Markdown (default: false).",
                },
                "include_body": {
                    "type": "boolean",
                    "description": "Include response body/markdown in output (default: true).",
                },
                "max_chars": {
                    "type": "integer",
                    "minimum": 256,
                    "maximum": MAX_FETCH_CHARS,
                    "description": f"Maximum body characters returned (default: {DEFAULT_FETCH_CHARS}).",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_extract",
        "description": (
            "Run a named declarative recipe extractor or an ad-hoc CSS/HTML-table/JS-var/"
            "JSONPath/regex/form/markdown extractor returning compact structured JSON."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP/HTTPS URL.",
                },
                "path": {
                    "type": "string",
                    "description": "Optional path overriding the extractor or URL path.",
                },
                "recipe_name": {
                    "type": "string",
                    "description": "Recipe name when using a named extractor.",
                },
                "extractor_name": {
                    "type": "string",
                    "description": "Named extractor defined in the active or specified recipe.",
                },
                "ext_type": {
                    "type": "string",
                    "enum": [
                        "js_var",
                        "css",
                        "html_table",
                        "jsonpath",
                        "regex",
                        "form",
                        "markdown",
                    ],
                    "description": "Ad-hoc extractor type when extractor_name is not provided.",
                },
                "query": {
                    "type": "string",
                    "description": "Extractor query (CSS selector, JS var name, JSONPath, regex, etc.).",
                },
                "schema": {
                    "type": "object",
                    "description": "Optional fail-closed output validation schema.",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_plan_write",
        "description": (
            "Generate a dry-run integrity-web-gate-plan/v2 JSON plan with live preimage, "
            "uplink/form guards, and rollback template (zero mutation)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP/HTTPS URL.",
                },
                "write_name": {
                    "type": "string",
                    "description": "Named write template in the recipe.",
                },
                "params": {
                    "type": "object",
                    "description": "Template parameters for the write operation.",
                },
                "recipe_name": {
                    "type": "string",
                    "description": "Optional recipe name (auto-probed if omitted).",
                },
                "uplink_ports": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "Protected uplink port numbers for anti-self-lockout guard.",
                },
                "out_path": {
                    "type": "string",
                    "description": "Optional workspace-relative path to save the plan JSON.",
                },
            },
            "required": ["url", "write_name", "params"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_apply_write",
        "description": (
            "Execute a integrity-web-gate-plan/v2 plan ONLY with explicit owner_go approval, "
            "DeviceLock, preimage drift check, post-verify, and immutable rollback artifact."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan": {
                    "type": "object",
                    "description": "Canonical integrity-web-gate-plan/v2 plan object.",
                },
                "owner_go": {
                    "type": "string",
                    "description": "Explicit Owner GO approval token/quote (required).",
                },
                "out_dir": {
                    "type": "string",
                    "description": "Optional workspace-relative directory for rollback_plan.json.",
                },
                "allow_uplink": {
                    "type": "boolean",
                    "description": "Explicitly override uplink port guard (default: false).",
                },
                "recipe_name": {
                    "type": "string",
                    "description": "Optional recipe name override.",
                },
            },
            "required": ["plan", "owner_go"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_record_cassette",
        "description": (
            "Record a secret-scrubbed HAR-lite offline replay cassette from one or more "
            "read-only GET requests against a target URL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP/HTTPS URL.",
                },
                "cassette_path": {
                    "type": "string",
                    "description": "Workspace-relative path where the cassette JSON is saved.",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of paths to record (defaults to URL path or ['/']).",
                },
            },
            "required": ["url", "cassette_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_replay_cassette",
        "description": (
            "Replay a recorded HAR-lite cassette deterministically offline with optional "
            "fault injection (zero live sockets)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cassette_path": {
                    "type": "string",
                    "description": "Workspace-relative path to the cassette JSON file.",
                },
                "path": {
                    "type": "string",
                    "description": "Request path to replay (default: '/').",
                },
                "method": {
                    "type": "string",
                    "description": "HTTP method to match in cassette (default: 'GET').",
                },
                "fault": {
                    "type": "string",
                    "description": "Optional fault injection mode.",
                },
                "strict_order": {
                    "type": "boolean",
                    "description": "Require strict sequential entry matching (default: false).",
                },
                "as_markdown": {
                    "type": "boolean",
                    "description": "Convert HTML replay body to GFM Markdown (default: false).",
                },
            },
            "required": ["cassette_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_learn_recipe",
        "description": (
            "Auto-generate and validate a declarative JSON driver recipe from a live target page."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP/HTTPS URL to inspect and learn.",
                },
                "name": {
                    "type": "string",
                    "description": "Optional recipe name.",
                },
                "save_path": {
                    "type": "string",
                    "description": "Optional workspace-relative path to save the learned recipe JSON.",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "web_fleet_scan",
        "description": (
            "Run concurrent read-only probes or fetches across multiple URLs "
            f"(bounded to <= {MAX_FLEET_URLS} URLs per call) with SSRF and secret protection."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": MAX_FLEET_URLS,
                    "description": f"List of target URLs (1 to {MAX_FLEET_URLS}).",
                },
                "mode": {
                    "type": "string",
                    "enum": ["probe", "fetch"],
                    "description": "Scan mode: 'probe' (default) or 'fetch'.",
                },
                "concurrency": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum concurrent workers (default: 10).",
                },
            },
            "required": ["urls"],
            "additionalProperties": False,
        },
    },
)


class WebDriverMcpServer:
    """Zero-dependency JSON-RPC 2.0 stdio MCP server for ``integrity_web_gate``."""

    def __init__(
        self,
        *,
        allow_loopback: bool = False,
        allow_private: bool = True,
        allowed_cidrs: tuple[str, ...] | list[str] = (),
        max_bytes: int = 10 * 1024 * 1024,
        timeout_s: float = 15.0,
        workspace_root: Path | str = ".",
        artifact_subdir: str = _ARTIFACT_SUBDIR,
        lock_dir: Path | str | None = None,
        verify_tls: bool = True,
        insecure_tls: bool = False,
        allow_writes: bool = False,
        strict_go_binding: bool = True,
        require_env_go: bool = True,
        policy: NetworkPolicy | None = None,
        scrubber: SecretScrubber | None = None,
        registry: UniversalDriverRegistry | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).expanduser().resolve()
        subdir = str(artifact_subdir or _ARTIFACT_SUBDIR).strip()
        if not subdir or "/" in subdir or "\\" in subdir or subdir in (".", ".."):
            raise PathJailError(f"Invalid artifact_subdir: {artifact_subdir!r}")
        self.artifact_root = (self.workspace_root / subdir).resolve()
        if not self.artifact_root.is_relative_to(self.workspace_root):
            raise PathJailError(f"artifact_root escapes workspace_root: {self.artifact_root}")
        self.lock_dir = Path(lock_dir).expanduser().resolve() if lock_dir is not None else None
        self.max_bytes = max(1, int(max_bytes))
        self.timeout_s = max(0.5, float(timeout_s))
        self.verify_tls = bool(verify_tls) and not bool(insecure_tls)
        self.insecure_tls = bool(insecure_tls)
        self.allow_writes = bool(allow_writes)
        self.strict_go_binding = bool(strict_go_binding)
        self.require_env_go = bool(require_env_go)

        self.scrubber = scrubber if scrubber is not None else SecretScrubber()
        self.policy = (
            policy
            if policy is not None
            else NetworkPolicy(
                allowed_cidrs=tuple(allowed_cidrs),
                allow_loopback=bool(allow_loopback),
                allow_private=bool(allow_private),
            )
        )
        self.registry = registry if registry is not None else UniversalDriverRegistry()

        self._tool_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "web_probe": self._tool_web_probe,
            "web_fetch": self._tool_web_fetch,
            "web_extract": self._tool_web_extract,
            "web_plan_write": self._tool_web_plan_write,
            "web_apply_write": self._tool_web_apply_write,
            "web_record_cassette": self._tool_web_record_cassette,
            "web_replay_cassette": self._tool_web_replay_cassette,
            "web_learn_recipe": self._tool_web_learn_recipe,
            "web_fleet_scan": self._tool_web_fleet_scan,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _resolve_safe_path(self, raw_path: str) -> Path:
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise PathJailError("Path must be a non-empty string")
        p = Path(raw_path)
        if p.is_absolute():
            resolved = p.resolve()
            if not resolved.is_relative_to(self.workspace_root):
                raise PathJailError(
                    f"Path {raw_path!r} escapes workspace_root {self.workspace_root}"
                )
            rel = resolved.relative_to(self.workspace_root)
            if not rel.parts:
                return self.workspace_root
            return PathJail.safe_join(self.workspace_root, *rel.parts)
        return PathJail.safe_join(self.workspace_root, raw_path)

    def _resolve_artifact_path(self, raw_path: str, *, is_dir: bool = False) -> Path:
        """Confine MCP file writes inside `<workspace_root>/.webdrv-artifacts` with strict name/suffix checks."""
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise PathJailError("Artifact path must be a non-empty string")
        p = Path(raw_path)
        if p.is_absolute():
            resolved = p.resolve()
            if not resolved.is_relative_to(self.artifact_root):
                raise PathJailError(
                    f"Write path {raw_path!r} must reside inside artifact sandbox {self.artifact_root}"
                )
            rel = resolved.relative_to(self.artifact_root)
            if not rel.parts:
                if is_dir:
                    return self.artifact_root
                raise PathJailError("Artifact file path cannot be the sandbox root directory")
            candidate = PathJail.safe_join(self.artifact_root, *rel.parts)
        else:
            candidate = PathJail.safe_join(self.artifact_root, raw_path)

        rel_parts = candidate.relative_to(self.artifact_root).parts
        for part in rel_parts:
            if part.lower() in _BLOCKED_ARTIFACT_NAMES:
                raise PathJailError(f"Blocked protected file/directory name: {part!r}")

        if not is_dir:
            suffix = candidate.suffix.lower()
            if suffix in _BLOCKED_ARTIFACT_SUFFIXES:
                raise PathJailError(f"Executable/script artifact suffix blocked: {suffix!r}")
            if suffix not in _ALLOWED_ARTIFACT_SUFFIXES:
                raise PathJailError(
                    f"MCP artifact writes require .json or .jsonl suffix, got: {candidate.name!r}"
                )
        return candidate

    def _resolve_replay_path(self, raw_path: str) -> Path:
        """Resolve a read-only cassette path from artifact_root first, falling back to workspace_root."""
        try:
            art = self._resolve_artifact_path(raw_path, is_dir=False)
            if art.exists():
                return art
        except PathJailError:
            pass
        return self._resolve_safe_path(raw_path)

    def _make_driver(
        self,
        target: str | None = None,
        *,
        recipe: DriverRecipe | str | None = None,
    ) -> SwissArmyDriver:
        drv = SwissArmyDriver(
            target=target,
            policy=self.policy,
            scrubber=self.scrubber,
            registry=self.registry,
            recipe=recipe,
            lock_dir=self.lock_dir,
            timeout_s=self.timeout_s,
            verify_tls=self.verify_tls,
            insecure_tls=self.insecure_tls,
        )
        if hasattr(drv.transport, "max_response_bytes"):
            drv.transport.max_response_bytes = self.max_bytes
        return drv

    def _register_sensitive_headers(self, headers: dict[str, str] | None) -> None:
        if not headers:
            return
        for k, v in headers.items():
            if isinstance(k, str) and isinstance(v, str) and k.lower() in _SENSITIVE_INPUT_HEADERS:
                self.scrubber.register(v)

    def _scrub_payload(self, payload: Any) -> Any:
        return self.scrubber.scrub_obj(payload)

    # ------------------------------------------------------------------
    # Tool implementations
    # ------------------------------------------------------------------

    def _tool_web_probe(self, args: dict[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        recipe = args.get("recipe")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("url must be a non-empty string")
        if recipe is not None and not isinstance(recipe, str):
            raise ValueError("recipe must be a string")
        origin, _ = _split_url_target_and_path(url)
        with self._make_driver(origin, recipe=recipe) as drv:
            matches = drv.probe()
            return {
                "url": origin,
                "active_recipe": drv.active_recipe.name if drv.active_recipe else None,
                "matches": [m.to_dict() for m in matches],
            }

    def _tool_web_fetch(self, args: dict[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        path = args.get("path")
        method = str(args.get("method") or "GET").upper()
        if method not in ("GET", "HEAD", "OPTIONS"):
            raise ValueError("web_fetch is read-only; method must be GET, HEAD, or OPTIONS")
        headers = args.get("headers")
        if headers is not None and (
            not isinstance(headers, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items())
        ):
            raise ValueError("headers must be an object mapping strings to strings")
        as_markdown = bool(args.get("as_markdown", False))
        include_body = bool(args.get("include_body", True))
        raw_max_chars = args.get("max_chars", DEFAULT_FETCH_CHARS)
        if isinstance(raw_max_chars, bool) or not isinstance(raw_max_chars, int):
            raise ValueError("max_chars must be an integer")
        max_chars = max(256, min(raw_max_chars, MAX_FETCH_CHARS))

        self._register_sensitive_headers(headers)
        origin, req_path = _split_url_target_and_path(url, path)

        with self._make_driver(origin) as drv:
            resp = drv.fetch(req_path, method=method, headers=headers, allow_action=False)
            scrubbed_headers = self.scrubber.scrub_headers(dict(resp.headers))
            result: dict[str, Any] = {
                "url": resp.url,
                "status": resp.status,
                "reason": resp.reason,
                "http_version": resp.http_version,
                "encoding": resp.encoding,
                "headers": scrubbed_headers,
                "content_length": len(resp.raw_bytes),
            }
            if include_body:
                content = DomExtractor.html_to_markdown(resp.text) if as_markdown else resp.text
                scrubbed_content = self.scrubber.scrub_text(content)
                truncated = len(scrubbed_content) > max_chars
                result["truncated"] = truncated
                key = "markdown" if as_markdown else "body"
                result[key] = scrubbed_content[:max_chars]
            return result

    def _tool_web_extract(self, args: dict[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        path = args.get("path")
        recipe_name = args.get("recipe_name")
        extractor_name = args.get("extractor_name")
        ext_type = args.get("ext_type")
        query = str(args.get("query") or "")
        schema = args.get("schema")
        if schema is not None and not isinstance(schema, dict):
            raise ValueError("schema must be an object")

        origin, req_path = _split_url_target_and_path(url, path)
        with self._make_driver(origin, recipe=recipe_name) as drv:
            data = drv.extract(
                extractor_name,
                recipe_name=recipe_name,
                path=req_path if (path is not None or not extractor_name) else None,
                ext_type=ext_type,
                query=query,
                schema=schema,
            )
            return {
                "url": origin,
                "path": req_path,
                "extractor": extractor_name or ext_type,
                "data": data,
            }

    def _tool_web_plan_write(self, args: dict[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        write_name = args.get("write_name")
        params = args.get("params")
        recipe_name = args.get("recipe_name")
        uplink_ports = args.get("uplink_ports") or []
        out_path = args.get("out_path")

        if not isinstance(write_name, str) or not write_name.strip():
            raise ValueError("write_name must be a non-empty string")
        if not isinstance(params, dict):
            raise ValueError("params must be an object")
        if not isinstance(uplink_ports, list) or not all(
            isinstance(p, int) and not isinstance(p, bool) for p in uplink_ports
        ):
            raise ValueError("uplink_ports must be a list of integers")

        safe_out = self._resolve_artifact_path(out_path, is_dir=False) if out_path is not None else None
        origin, _ = _split_url_target_and_path(url)

        with self._make_driver(origin, recipe=recipe_name) as drv:
            plan = drv.plan_write(
                write_name,
                params,
                recipe_name=recipe_name,
                uplink_ports=uplink_ports,
                out_path=safe_out,
            )
            if safe_out is not None:
                plan = dict(plan)
                plan["out_path"] = str(safe_out)
            return plan

    def _tool_web_apply_write(self, args: dict[str, Any]) -> dict[str, Any]:
        if not self.allow_writes:
            raise GoRequiredError(
                "Write execution disabled by default; start MCP server with --allow-writes"
            )
        plan = args.get("plan")
        if not isinstance(plan, dict):
            raise ValueError("plan must be a integrity-web-gate-plan/v2 object")
        owner_go = args.get("owner_go")
        if not isinstance(owner_go, str) or not owner_go.strip():
            raise GoRequiredError(
                "Explicit owner_go approval token is required for web_apply_write"
            )
        out_dir = args.get("out_dir")
        safe_out_dir = (
            self._resolve_artifact_path(out_dir, is_dir=True)
            if out_dir is not None
            else None
        )
        allow_uplink = bool(args.get("allow_uplink", False))
        recipe_name = args.get("recipe_name") or plan.get("recipe")

        plan_target = plan.get("target")
        if not isinstance(plan_target, str) or not plan_target.strip():
            raise ValueError("plan.target must be a non-empty URL string")
        origin, _ = _split_url_target_and_path(plan_target)
        target_host = urllib.parse.urlsplit(origin).hostname or origin
        plan_sha256 = str(
            plan.get("plan_sha256")
            or plan.get("preimage_sha256")
            or hashlib.sha256(
                json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        )
        GoVerifier.verify(
            owner_go,
            target_host=target_host,
            plan_sha256=plan_sha256,
            strict_binding=self.strict_go_binding,
            require_env_go=self.require_env_go,
        )

        with self._make_driver(origin, recipe=recipe_name) as drv:
            return drv.apply_write(
                plan,
                owner_go=owner_go,
                out_dir=safe_out_dir,
                allow_uplink=allow_uplink,
                strict_binding=self.strict_go_binding,
                require_env_go=self.require_env_go,
            )

    def _tool_web_record_cassette(self, args: dict[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        cassette_path = args.get("cassette_path")
        if not isinstance(cassette_path, str) or not cassette_path.strip():
            raise ValueError("cassette_path must be a non-empty string")
        safe_path = self._resolve_artifact_path(cassette_path, is_dir=False)
        origin, default_path = _split_url_target_and_path(url)

        raw_paths = args.get("paths")
        if raw_paths is None:
            paths = [default_path]
        else:
            if not isinstance(raw_paths, list) or not raw_paths or not all(
                isinstance(p, str) and p.strip() for p in raw_paths
            ):
                raise ValueError("paths must be a non-empty list of path strings")
            paths = list(raw_paths)

        with self._make_driver(origin) as drv:
            rec = drv.record_cassette(safe_path)
            recorded_statuses: list[dict[str, Any]] = []
            for p in paths:
                resp = drv.fetch(p, method="GET", allow_action=False)
                recorded_statuses.append({"path": p, "status": resp.status})
            saved_path = drv.save_cassette(safe_path)
            return {
                "cassette_path": str(saved_path or safe_path),
                "entries_recorded": len(rec.entries),
                "recorded": recorded_statuses,
            }

    def _tool_web_replay_cassette(self, args: dict[str, Any]) -> dict[str, Any]:
        cassette_path = args.get("cassette_path")
        if not isinstance(cassette_path, str) or not cassette_path.strip():
            raise ValueError("cassette_path must be a non-empty string")
        safe_path = self._resolve_replay_path(cassette_path)
        req_path = str(args.get("path") or "/")
        method = str(args.get("method") or "GET").upper()
        fault = args.get("fault")
        strict_order = bool(args.get("strict_order", False))
        as_markdown = bool(args.get("as_markdown", False))

        with self._make_driver(None) as drv:
            drv.replay_cassette(safe_path, fault=fault, strict_order=strict_order)
            resp = drv.fetch(req_path, method=method, allow_action=False)
            content = DomExtractor.html_to_markdown(resp.text) if as_markdown else resp.text
            key = "markdown" if as_markdown else "body"
            return {
                "cassette_path": str(safe_path),
                "path": req_path,
                "method": method,
                "status": resp.status,
                "reason": resp.reason,
                "headers": self.scrubber.scrub_headers(dict(resp.headers)),
                key: self.scrubber.scrub_text(content),
            }

    def _tool_web_learn_recipe(self, args: dict[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        name = args.get("name")
        save_path = args.get("save_path")
        safe_save = (
            self._resolve_artifact_path(save_path, is_dir=False)
            if save_path is not None
            else None
        )
        origin, req_path = _split_url_target_and_path(url)

        try:
            learner_mod = importlib.import_module("integrity_web_gate.recipe_learner")
        except ImportError as exc:
            raise RuntimeError(
                "core.recipe_learner is not installed/available yet"
            ) from exc

        with self._make_driver(origin) as drv:
            recipe_obj: Any = None
            if hasattr(learner_mod, "learn_recipe"):
                fn = learner_mod.learn_recipe
                sig = inspect.signature(fn)
                kwargs: dict[str, Any] = {}
                if "name" in sig.parameters and name is not None:
                    kwargs["name"] = name
                if "path" in sig.parameters:
                    kwargs["path"] = req_path
                if "driver" in sig.parameters:
                    kwargs["driver"] = drv
                    recipe_obj = fn(**kwargs)
                else:
                    recipe_obj = fn(drv, **kwargs)
            elif hasattr(learner_mod, "RecipeLearner"):
                learner = learner_mod.RecipeLearner()
                if hasattr(learner, "learn_from_url"):
                    recipe_name = str(name).strip() if name else "learned_site"
                    recipe_obj = learner.learn_from_url(drv, name=recipe_name, path=req_path)
                else:
                    recipe_obj = learner.learn(path=req_path, name=name)
            else:
                raise RuntimeError("core.recipe_learner exposes neither learn_recipe nor RecipeLearner")

            if isinstance(recipe_obj, DriverRecipe):
                recipe_dict = recipe_obj.to_dict()
            elif isinstance(recipe_obj, dict):
                validated = DriverRecipe.from_dict(recipe_obj)
                recipe_dict = validated.to_dict()
            else:
                raise RuntimeError("Learned recipe must be a DriverRecipe or dict")

            if safe_save is not None:
                safe_save.parent.mkdir(parents=True, exist_ok=True)
                safe_save.write_text(
                    json.dumps(recipe_dict, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )

            return {
                "url": origin,
                "recipe": recipe_dict,
                "saved_path": str(safe_save) if safe_save is not None else None,
            }

    def _tool_web_fleet_scan(self, args: dict[str, Any]) -> dict[str, Any]:
        urls = args.get("urls")
        if not isinstance(urls, list) or not urls:
            raise ValueError("urls must be a non-empty list of URL strings")
        if len(urls) > MAX_FLEET_URLS:
            raise ValueError(f"urls count {len(urls)} exceeds maximum {MAX_FLEET_URLS}")
        if not all(isinstance(u, str) and u.strip() for u in urls):
            raise ValueError("every item in urls must be a non-empty string")

        mode = str(args.get("mode") or "probe").lower()
        if mode not in ("probe", "fetch"):
            raise ValueError("mode must be 'probe' or 'fetch'")
        raw_conc = args.get("concurrency", 10)
        if isinstance(raw_conc, bool) or not isinstance(raw_conc, int):
            raise ValueError("concurrency must be an integer")
        concurrency = max(1, min(raw_conc, 50))

        # Prefer AsyncFleetRunner from core.async_engine for concurrent fetch scans.
        try:
            async_mod = importlib.import_module("integrity_web_gate.async_engine")
            runner_cls = getattr(async_mod, "AsyncFleetRunner", None)
            transport_cls = getattr(async_mod, "AsyncUniversalTransport", None)
            task_cls = getattr(async_mod, "FleetTask", None)
        except ImportError:
            runner_cls = None
            transport_cls = None
            task_cls = None

        if (
            mode == "fetch"
            and runner_cls is not None
            and transport_cls is not None
            and task_cls is not None
        ):
            async def _run_async_fleet() -> tuple[list[dict[str, Any]], dict[str, Any]]:
                transport = transport_cls(
                    None,
                    policy=self.policy,
                    scrubber=self.scrubber,
                    default_deadline_s=self.timeout_s,
                    max_response_bytes=self.max_bytes,
                    verify_tls=self.verify_tls,
                    insecure_tls=self.insecure_tls,
                )
                try:
                    runner = runner_cls(transport, max_concurrency=concurrency)
                    tasks = [
                        task_cls(task_id=f"t{idx}", url=u, method="GET", allow_action=False)
                        for idx, u in enumerate(urls)
                    ]
                    fleet_results, summary = await runner.run(tasks)
                    out_items: list[dict[str, Any]] = []
                    for r in fleet_results:
                        item: dict[str, Any] = {
                            "url": r.url,
                            "ok": r.ok,
                            "status": r.status,
                            "latency_ms": round(r.latency_ms, 2),
                        }
                        if r.response is not None:
                            item["content_length"] = len(r.response.raw_bytes)
                        if r.error:
                            item["error"] = (
                                f"{r.error_type or 'Error'}: "
                                f"{self.scrubber.scrub_text(r.error)}"
                            )
                        out_items.append(item)
                    summary_dict = {
                        "total_tasks": summary.total_tasks,
                        "ok_count": summary.ok_count,
                        "error_count": summary.error_count,
                        "total_s": round(summary.total_s, 4),
                    }
                    return out_items, summary_dict
                finally:
                    await transport.close()

            results, summary_dict = asyncio.run(_run_async_fleet())
            return {
                "mode": mode,
                "count": len(urls),
                "summary": summary_dict,
                "results": results,
            }

        # Safe stdlib ThreadPoolExecutor fallback enforcing NetworkPolicy & SecretScrubber.
        def _scan_one(target_url: str) -> dict[str, Any]:
            try:
                origin, req_path = _split_url_target_and_path(target_url)
                with self._make_driver(origin) as drv:
                    if mode == "probe":
                        matches = drv.probe()
                        return {
                            "url": target_url,
                            "ok": True,
                            "active_recipe": drv.active_recipe.name if drv.active_recipe else None,
                            "matches": [m.to_dict() for m in matches],
                        }
                    resp = drv.fetch(req_path, method="GET", allow_action=False)
                    return {
                        "url": resp.url,
                        "ok": True,
                        "status": resp.status,
                        "content_length": len(resp.raw_bytes),
                    }
            except Exception as exc:
                return {
                    "url": target_url,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {self.scrubber.scrub_text(str(exc))}",
                }

        workers = min(concurrency, len(urls), 20)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_scan_one, urls))
        return {"mode": mode, "count": len(urls), "results": results}

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 request dispatch & stdio loop
    # ------------------------------------------------------------------

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Handle a single decoded JSON-RPC 2.0 request dict. Returns None for notifications."""
        if not isinstance(req, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request")

        has_id = "id" in req
        req_id = req.get("id")
        method = req.get("method")
        if not isinstance(method, str) or not method:
            return (
                _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")
                if has_id
                else None
            )

        # Notifications must never produce a JSON-RPC response.
        if method == "notifications/initialized" or (
            not has_id and method.startswith("notifications/")
        ):
            return None
        if not has_id:
            return None

        if method == "initialize":
            params = req.get("params") or {}
            requested_ver = (
                params.get("protocolVersion") if isinstance(params, dict) else None
            )
            proto_ver = (
                requested_ver
                if requested_ver in SUPPORTED_PROTOCOL_VERSIONS
                else MCP_PROTOCOL_VERSION
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": proto_ver,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "integrity-web-gate-mcp",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": list(_TOOL_DEFINITIONS)})

        if method == "tools/call":
            params = req.get("params")
            if not isinstance(params, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or tool_name not in self._tool_handlers:
                return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error(
                    req_id, -32602, "Invalid params: arguments must be an object"
                )
            try:
                raw_payload = self._tool_handlers[tool_name](arguments)
                scrubbed_payload = self._scrub_payload(raw_payload)
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    scrubbed_payload, indent=2, ensure_ascii=False
                                ),
                            }
                        ],
                        "structuredContent": scrubbed_payload,
                        "isError": False,
                    },
                )
            except Exception as exc:
                safe_msg = self.scrubber.scrub_text(f"{type(exc).__name__}: {exc}")
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": safe_msg}],
                        "isError": True,
                    },
                )

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        *,
        max_line_bytes: int = MAX_STDIO_LINE_BYTES,
    ) -> int:
        """Run the bounded newline-delimited JSON-RPC 2.0 loop over stdio."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        cap = max(64, int(max_line_bytes))
        while True:
            raw_line = in_stream.readline(cap + 1)
            if not raw_line:
                break
            if len(raw_line) > cap:
                if not raw_line.endswith("\n"):
                    while True:
                        chunk = in_stream.readline(65536)
                        if not chunk or chunk.endswith("\n"):
                            break
                err = _jsonrpc_error(
                    None,
                    -32600,
                    f"Invalid Request: line exceeds maximum limit ({cap} bytes)",
                )
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                err = _jsonrpc_error(None, -32700, "Parse error")
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()
        return 0


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m integrity_web_gate.mcp_server",
        description="Zero-dependency JSON-RPC 2.0 Stdio MCP server for integrity-web-gate.",
    )
    parser.add_argument(
        "--allow-loopback",
        action="store_true",
        default=False,
        help="Allow 127.0.0.1/::1 loopback targets (for local dev/testing only).",
    )
    parser.add_argument(
        "--allow-private",
        dest="allow_private",
        action="store_true",
        default=True,
        help="Allow RFC1918 private IP ranges (default: true).",
    )
    parser.add_argument(
        "--disallow-private",
        "--no-private",
        dest="allow_private",
        action="store_false",
        help="Block RFC1918 private IP ranges unless explicitly allowed via --allowed-cidr.",
    )
    parser.add_argument(
        "--allowed-cidr",
        action="append",
        default=[],
        help="Restrict targets to specific CIDR(s) (can be repeated).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=10 * 1024 * 1024,
        help="Maximum HTTP response size in bytes (default: 10485760).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Default per-request timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--workspace-root",
        "--work-dir",
        dest="workspace_root",
        type=str,
        default=".",
        help="Workspace root for PathJail file operations (default: current directory).",
    )
    parser.add_argument(
        "--lock-dir",
        type=str,
        default=None,
        help="Directory for DeviceLock mutex files.",
    )
    parser.add_argument(
        "--insecure-tls",
        action="store_true",
        default=False,
        help="Disable TLS certificate verification (opt-in only).",
    )
    parser.add_argument(
        "--allow-writes",
        action="store_true",
        default=False,
        help="Enable mutating web_apply_write execution (disabled by default).",
    )
    parser.add_argument(
        "--strict-go-binding",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Require target and plan_sha256 tags in Owner GO tokens (enabled by default).",
    )
    parser.add_argument(
        "--require-env-go",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Require HMAC-signed or host-env-verified Owner GO tokens (enabled by default).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    server = WebDriverMcpServer(
        allow_loopback=args.allow_loopback,
        allow_private=args.allow_private,
        allowed_cidrs=args.allowed_cidr,
        max_bytes=args.max_bytes,
        timeout_s=args.timeout,
        workspace_root=args.workspace_root,
        lock_dir=args.lock_dir,
        insecure_tls=args.insecure_tls,
        allow_writes=args.allow_writes,
        strict_go_binding=args.strict_go_binding,
        require_env_go=args.require_env_go,
    )
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
