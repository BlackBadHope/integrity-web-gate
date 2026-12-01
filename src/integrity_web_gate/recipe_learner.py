"""Auto-Learner for Declarative Site/Device Recipes (`integrity_web_gate.recipe_learner`).

Inspects live or fixture ``HttpResponse`` objects using safe, stdlib-only parsers
(``DomExtractor``, ``JsLiteralParser``) and synthesizes a strictly-validated
``DriverRecipe`` dictionary ready for immediate extraction or ``PathJail``-guarded
JSON persistence.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import Any

from .engine import SwissArmyDriver
from .parsers import DomExtractor, JsLiteralParser
from .recipes import DriverRecipe
from .security import PathJail, PathJailError, SecretScrubber, validate_safe_regex
from .transport import HttpResponse

_SAFE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,47}$")
_XML_ROOT_RE = re.compile(r"<([A-Za-z][A-Za-z0-9:_-]{1,32})(?:[\s>/])")
_SECRET_LIKE_FIELDS = frozenset({"password", "passwd", "pass", "pwd", "secret", "token", "csrf"})


def _safe_title_regex(title: str) -> str:
    """Build a ReDoS-safe literal regex from an HTML <title> string."""
    cleaned = " ".join((title or "").split()).strip()
    if not cleaned:
        return ""
    snippet = cleaned[:64]
    candidate = re.escape(snippet)
    try:
        validate_safe_regex(candidate)
    except ValueError:
        return ""
    return candidate


def _sanitize_slug(raw: str, fallback: str = "item") -> str:
    """Turn an arbitrary identifier into a safe extractor key."""
    slug = re.sub(r"[^A-Za-z0-9_]+", "_", (raw or "").strip()).strip("_").lower()
    if not slug or not slug[0].isalpha():
        slug = f"{fallback}_{slug}" if slug else fallback
    return slug[:40]


def _base_media_type(content_type: str) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


def _sanitize_form_action(raw_action: Any, fallback_path: str) -> str:
    """Accept relative same-origin form action paths only; reject schemes/protocol-relative URLs."""
    fallback = fallback_path if fallback_path and fallback_path.startswith("/") else "/"
    action = str(raw_action or "").strip()
    if not action or action.startswith("#"):
        return fallback
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in action):
        return fallback
    if action.startswith(("//", "\\\\")):
        return fallback
    parsed = urllib.parse.urlsplit(action)
    if parsed.scheme or parsed.netloc:
        return fallback
    head = action.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in head:
        return fallback
    clean = action.split("#", 1)[0].strip()
    if not clean:
        return fallback
    if clean.startswith("/"):
        return clean
    if clean.startswith("?"):
        return fallback.split("?", 1)[0] + clean
    joined = urllib.parse.urljoin(fallback, clean)
    j_parsed = urllib.parse.urlsplit(joined)
    if j_parsed.scheme or j_parsed.netloc or not joined.startswith("/"):
        return fallback
    return joined


class RecipeLearner:
    """Synthesizes validated declarative ``DriverRecipe`` dicts from HTTP responses."""

    def __init__(self, *, scrubber: SecretScrubber | None = None) -> None:
        self._scrubber = scrubber or SecretScrubber()

    @staticmethod
    def _detect_auth(
        status: int | None,
        headers: dict[str, str],
        forms: list[dict[str, Any]],
        path: str,
        is_json: bool,
    ) -> dict[str, Any]:
        www_auth = headers.get("www-authenticate", "")
        www_low = www_auth.lower()
        if "digest" in www_low:
            return {"strategy": "digest", "config": {}, "logout": {}}
        if "basic" in www_low:
            return {"strategy": "basic", "config": {}, "logout": {}}
        if "bearer" in www_low:
            return {
                "strategy": "bearer",
                "config": {"header": "Authorization", "prefix": "Bearer"},
                "logout": {},
            }

        # Inspect HTML forms for login/password + CSRF patterns
        for form in forms:
            inputs = form.get("inputs") or []
            hidden = form.get("hidden") or {}
            fields = form.get("fields") or []

            pwd_field = ""
            user_field = ""
            csrf_field = ""

            for inp in inputs:
                itype = str(inp.get("type", "")).lower()
                iname = str(inp.get("name", ""))
                iname_low = iname.lower()
                if itype == "password" or any(tok in iname_low for tok in ("pass", "pwd")):
                    if not pwd_field:
                        pwd_field = iname
                elif itype in ("text", "email") and any(
                    tok in iname_low for tok in ("user", "login", "email", "account", "name")
                ):
                    if not user_field:
                        user_field = iname

            for hname in hidden:
                hlow = str(hname).lower()
                if any(tok in hlow for tok in ("csrf", "token", "nonce", "xsrf", "authenticity")):
                    csrf_field = str(hname)
                    break

            if not user_field:
                for fname in fields:
                    flow = str(fname).lower()
                    if any(tok in flow for tok in ("user", "login", "email")):
                        user_field = str(fname)
                        break

            if pwd_field:
                action = _sanitize_form_action(form.get("action"), path or "/")
                cfg: dict[str, Any] = {
                    "login_path": path or "/",
                    "action_path": action,
                    "username_field": user_field or "username",
                    "password_field": pwd_field,
                }
                if csrf_field:
                    cfg["csrf_field"] = csrf_field
                return {
                    "strategy": "form_csrf",
                    "config": cfg,
                    "logout": {},
                }

        if status in (401, 403) and is_json:
            return {
                "strategy": "bearer",
                "config": {"header": "Authorization", "prefix": "Bearer"},
                "logout": {},
            }

        return {"strategy": "none", "config": {}, "logout": {}}

    @staticmethod
    def _build_json_extractors(
        parsed: Any, path: str
    ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
        """Return (extractors, fingerprint_tokens, is_openapi)."""
        extractors: dict[str, dict[str, Any]] = {}
        tokens: list[str] = []
        is_openapi = False

        if isinstance(parsed, dict):
            keys = [str(k) for k in parsed.keys()]
            if ("openapi" in parsed or "swagger" in parsed) and "paths" in parsed:
                is_openapi = True
                if "openapi" in parsed:
                    tokens.append('"openapi"')
                else:
                    tokens.append('"swagger"')
                tokens.append('"paths"')
                if "info" in parsed:
                    extractors["openapi_info"] = {
                        "path": path,
                        "method": "GET",
                        "type": "jsonpath",
                        "query": "$.info",
                        "schema": {"type": "array"},
                    }
                extractors["openapi_paths"] = {
                    "path": path,
                    "method": "GET",
                    "type": "jsonpath",
                    "query": "$.paths",
                    "schema": {"type": "array"},
                }
                if "components" in parsed:
                    extractors["openapi_components"] = {
                        "path": path,
                        "method": "GET",
                        "type": "jsonpath",
                        "query": "$.components",
                        "schema": {"type": "array"},
                    }
                return extractors, tokens, True

            for k in keys[:6]:
                if k.lower() not in _SECRET_LIKE_FIELDS:
                    tokens.append(f'"{k}"')

            # Prioritize list/dict keys for structured extraction
            ordered_keys = sorted(
                keys,
                key=lambda k: (0 if isinstance(parsed[k], (list, dict)) else 1, k),
            )
            for k in ordered_keys[:4]:
                if not _SAFE_KEY_RE.fullmatch(k):
                    continue
                ext_key = _sanitize_slug(k, fallback="field")
                val = parsed[k]
                query = f"$.{k}[*]" if isinstance(val, list) else f"$.{k}"
                extractors[ext_key] = {
                    "path": path,
                    "method": "GET",
                    "type": "jsonpath",
                    "query": query,
                    "schema": {"type": "array"},
                }

            if not extractors:
                extractors["root"] = {
                    "path": path,
                    "method": "GET",
                    "type": "jsonpath",
                    "query": "$",
                    "schema": {"type": "array"},
                }
        elif isinstance(parsed, list):
            extractors["items"] = {
                "path": path,
                "method": "GET",
                "type": "jsonpath",
                "query": "$[*]",
                "schema": {"type": "array"},
            }
            if parsed and isinstance(parsed[0], dict):
                for k in list(parsed[0].keys())[:4]:
                    if str(k).lower() not in _SECRET_LIKE_FIELDS:
                        tokens.append(f'"{k}"')

        return extractors, tokens, is_openapi

    @staticmethod
    def _build_html_or_text_extractors(
        body: str,
        path: str,
        tables: list[Any],
        forms: list[dict[str, Any]],
        links: list[dict[str, str]],
        js_vars: dict[str, Any],
        is_xml: bool,
    ) -> tuple[dict[str, dict[str, Any]], list[str]]:
        extractors: dict[str, dict[str, Any]] = {}
        tokens: list[str] = []

        if tables:
            extractors["tables"] = {
                "path": path,
                "method": "GET",
                "type": "html_table",
                "query": "table",
                "schema": {"type": "array"},
            }
            tokens.append("<table")

        if js_vars:
            extractors["js_vars"] = {
                "path": path,
                "method": "GET",
                "type": "js_var",
                "query": "*",
                "schema": {"type": "object"},
            }
            for vname in list(js_vars.keys())[:4]:
                tokens.append(str(vname))

        if forms:
            extractors["forms"] = {
                "path": path,
                "method": "GET",
                "type": "form",
                "query": "",
                "schema": {"type": "array"},
            }
            tokens.append("<form")

        if links:
            extractors["links"] = {
                "path": path,
                "method": "GET",
                "type": "css",
                "query": "a[href]",
                "schema": {"type": "array"},
            }

        if is_xml:
            m = _XML_ROOT_RE.search(body[:2048])
            if m:
                tokens.append(f"<{m.group(1)}")

        # Always include markdown/text summary fallback when no structured extractor or as primary doc view
        if not extractors or (not tables and not js_vars and not forms):
            extractors["page_markdown"] = {
                "path": path,
                "method": "GET",
                "type": "markdown",
                "query": "",
                "schema": {"type": "string"},
            }

        return extractors, tokens

    def learn_from_response(
        self,
        name: str,
        response: HttpResponse,
        *,
        path: str = "/",
        description: str = "",
    ) -> dict[str, Any]:
        """Inspect an ``HttpResponse`` and synthesize a validated recipe dict."""
        norm_path = path if path.startswith("/") else f"/{path}"
        status = response.status if isinstance(response.status, int) else 200
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        body = response.text or ""

        ctype = _base_media_type(headers.get("content-type", ""))
        server_hdr = headers.get("server", "").strip()

        parsed_json: Any = None
        is_json = False
        stripped = body.lstrip()
        if "json" in ctype or stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed_json = json.loads(body)
                if isinstance(parsed_json, (dict, list)):
                    is_json = True
            except (json.JSONDecodeError, TypeError, ValueError):
                parsed_json = None

        is_xml = ("xml" in ctype or "rss" in ctype or "atom" in ctype) and not is_json

        meta = DomExtractor.extract_meta(body) if not is_json else {}
        title = self._scrubber.scrub_text(str(meta.get("title", "") or "").strip())
        forms = DomExtractor.extract_forms(body) if (not is_json and not is_xml) else []
        tables = DomExtractor.extract_tables(body) if (not is_json and not is_xml) else []
        links = DomExtractor.extract_links(body) if (not is_json and not is_xml) else []
        js_vars = JsLiteralParser().parse_vars(body) if (not is_json and not is_xml) else {}

        auth_block = self._detect_auth(status, headers, forms, norm_path, is_json)

        if is_json:
            extractors, body_tokens, is_openapi = self._build_json_extractors(
                parsed_json, norm_path
            )
        else:
            is_openapi = False
            extractors, body_tokens = self._build_html_or_text_extractors(
                body, norm_path, tables, forms, links, js_vars, is_xml
            )

        # Build fingerprint
        headers_contain: dict[str, str] = {}
        if ctype:
            headers_contain["content-type"] = self._scrubber.scrub_text(ctype)
        if server_hdr:
            # Use first token (product name) to avoid brittle version pins
            server_tok = self._scrubber.scrub_text(
                server_hdr.split("/", 1)[0].split(" ", 1)[0].strip()
            )
            if server_tok and len(server_tok) <= 32:
                headers_contain["server"] = server_tok

        title_regex = _safe_title_regex(title)

        # Ensure at least one content/header signal exists for _score_recipe
        dedup_tokens: list[str] = []
        for tok in body_tokens:
            clean_tok = self._scrubber.scrub_text(str(tok))
            if clean_tok and clean_tok not in dedup_tokens:
                dedup_tokens.append(clean_tok)
        if not dedup_tokens and not headers_contain and not title_regex:
            # Fallback to first non-empty line token (scrubbed before slicing/persisting)
            first_line = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
            if first_line:
                scrubbed_line = self._scrubber.scrub_text(first_line)
                if scrubbed_line:
                    dedup_tokens.append(scrubbed_line[:40])

        status_list = [status] if status != 401 else [200, 401]
        fingerprint: dict[str, Any] = {
            "probe_path": norm_path,
            "status_in": status_list,
            "headers_contain": headers_contain,
            "body_any": dedup_tokens[:6],
            "body_all": [],
            "title_regex": title_regex,
            "weight": 75 if is_openapi else 65,
        }

        auto_desc = self._scrubber.scrub_text(
            description.strip()
            if description
            else (
                f"Auto-learned OpenAPI recipe for {name}"
                if is_openapi
                else f"Auto-learned recipe for {name} ({ctype or 'text'})"
            )
        )

        recipe_dict: dict[str, Any] = {
            "name": name,
            "version": "1.0.0",
            "tier": "http",
            "description": auto_desc,
            "fingerprint": fingerprint,
            "transport": {
                "scheme": "http",
                "charset": response.encoding or "utf-8",
                "raw_http09": bool(getattr(response, "is_http09", False)),
                "keep_alive": True,
                "rate_limit_ms": 100,
                "action_deny": ["reboot", "reset", "factory", "delete", "destroy"],
                "secret_deny": ["password", "passwd", "token", "secret", "Authorization"],
            },
            "auth": auth_block,
            "extractors": extractors,
            "writes": {},
        }

        # Fail-closed validation through DriverRecipe.from_dict
        validated = DriverRecipe.from_dict(recipe_dict)
        return validated.to_dict()

    def learn_from_url(
        self,
        driver: SwissArmyDriver,
        name: str,
        path: str = "/",
        *,
        description: str = "",
    ) -> dict[str, Any]:
        """Fetch ``path`` via guarded ``driver.fetch()`` and learn a recipe."""
        resp = driver.fetch(path)
        return self.learn_from_response(
            name, resp, path=path, description=description
        )

    @staticmethod
    def save_recipe(
        recipe_dict: dict[str, Any],
        out_path: Path | str,
        *,
        root: Path | str | None = None,
    ) -> Path:
        """Validate ``recipe_dict`` and write it safely through ``PathJail``."""
        validated = DriverRecipe.from_dict(recipe_dict)
        base = (Path(root) if root is not None else Path.cwd()).resolve()
        target_raw = Path(out_path)
        if target_raw.is_absolute():
            resolved_target = target_raw.resolve()
            if not resolved_target.is_relative_to(base):
                raise PathJailError(
                    f"Absolute path {resolved_target} escapes root {base}"
                )
            rel_parts = resolved_target.relative_to(base).parts
            if not rel_parts:
                raise PathJailError("Target path cannot be the root directory itself")
            safe_path = PathJail.safe_join(base, *rel_parts)
        else:
            safe_path = PathJail.safe_join(base, target_raw.as_posix())

        safe_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(validated.to_dict(), indent=2, ensure_ascii=False) + "\n"
        safe_path.write_text(payload, encoding="utf-8")
        return safe_path
