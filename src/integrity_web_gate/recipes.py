"""Declarative Site/Device Recipe Engine & Universal Driver Registry (Tier 2).

Loads strictly-validated JSON recipes (zero ``eval`` / ``exec`` / dynamic code)
and combines them with built-in Python drivers (``des1210web``, ``des1228``,
``des3028web``) for confidence-ranked auto-fingerprinting and declarative
data extraction.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .parsers import (
    DomExtractor,
    JsonPathExtractor,
    JsLiteralParser,
    SchemaValidator,
)
from .security import MAX_REGEX_SCAN_CHARS, validate_safe_regex


class RecipeValidationError(ValueError):
    """Raised when a declarative recipe JSON contains unknown, invalid, or unsafe keys."""


_ALLOWED_TOP_KEYS = frozenset(
    {
        "name",
        "version",
        "tier",
        "description",
        "fingerprint",
        "transport",
        "auth",
        "extractors",
        "writes",
    }
)
_ALLOWED_TIERS = frozenset({"http", "browser", "auto"})
_ALLOWED_FINGERPRINT_KEYS = frozenset(
    {"probe_path", "status_in", "headers_contain", "body_any", "body_all", "title_regex", "weight"}
)
_ALLOWED_TRANSPORT_KEYS = frozenset(
    {"scheme", "charset", "raw_http09", "keep_alive", "rate_limit_ms", "action_deny", "secret_deny"}
)
_ALLOWED_AUTH_KEYS = frozenset({"strategy", "config", "logout"})
_ALLOWED_EXTRACTOR_KEYS = frozenset({"path", "method", "type", "query", "schema"})
_ALLOWED_EXTRACTOR_TYPES = frozenset(
    {"js_var", "css", "html_table", "jsonpath", "regex", "form", "markdown"}
)
_ALLOWED_WRITE_KEYS = frozenset(
    {"pre_read", "form_check", "guards", "request_template", "expected", "rollback_template"}
)
_FORBIDDEN_UNSAFE_KEYS = frozenset(
    {
        "eval",
        "exec",
        "code",
        "python",
        "script",
        "lambda",
        "command",
        "shell",
        "import",
        "__class__",
        "__globals__",
        "__subclasses__",
        "__builtins__",
    }
)
_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def _scan_forbidden_keys(obj: Any, path: str = "$") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_low = str(k).lower()
            if k_low in _FORBIDDEN_UNSAFE_KEYS:
                raise RecipeValidationError(f"{path}.{k}: unsafe/executable key forbidden in recipes")
            _scan_forbidden_keys(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_forbidden_keys(item, f"{path}[{idx}]")


def _check_allowed_keys(d: dict[str, Any], allowed: frozenset[str], ctx: str) -> None:
    if not isinstance(d, dict):
        raise RecipeValidationError(f"{ctx} must be an object")
    unknown = set(d.keys()) - allowed
    if unknown:
        raise RecipeValidationError(f"{ctx} contains unknown keys: {sorted(unknown)!r}")


@dataclass(frozen=True)
class DriverRecipe:
    """Strictly-validated declarative driver recipe loaded from JSON."""

    name: str
    version: str
    tier: str
    description: str
    fingerprint: dict[str, Any] = field(default_factory=dict)
    transport: dict[str, Any] = field(default_factory=dict)
    auth: dict[str, Any] = field(default_factory=dict)
    extractors: dict[str, dict[str, Any]] = field(default_factory=dict)
    writes: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DriverRecipe:
        if not isinstance(data, dict):
            raise RecipeValidationError("Recipe root must be a JSON object")
        _scan_forbidden_keys(data)
        _check_allowed_keys(data, _ALLOWED_TOP_KEYS, "recipe")

        for req in ("name", "version", "tier", "description"):
            if req not in data or not isinstance(data[req], str) or not data[req].strip():
                raise RecipeValidationError(f"recipe.{req} must be a non-empty string")

        name = data["name"].strip()
        if not _NAME_RE.fullmatch(name):
            raise RecipeValidationError(f"recipe.name invalid: {name!r}")

        tier = data["tier"].strip().lower()
        if tier not in _ALLOWED_TIERS:
            raise RecipeValidationError(
                f"recipe.tier must be one of {sorted(_ALLOWED_TIERS)}, got {tier!r}"
            )

        fp = data.get("fingerprint", {})
        _check_allowed_keys(fp, _ALLOWED_FINGERPRINT_KEYS, "recipe.fingerprint")
        if "title_regex" in fp and fp["title_regex"]:
            try:
                validate_safe_regex(fp["title_regex"])
            except ValueError as exc:
                raise RecipeValidationError(f"Invalid fingerprint.title_regex: {exc}") from exc

        tr = data.get("transport", {})
        _check_allowed_keys(tr, _ALLOWED_TRANSPORT_KEYS, "recipe.transport")

        auth = data.get("auth", {})
        _check_allowed_keys(auth, _ALLOWED_AUTH_KEYS, "recipe.auth")

        extractors = data.get("extractors", {})
        if not isinstance(extractors, dict):
            raise RecipeValidationError("recipe.extractors must be an object")
        for ext_name, ext_cfg in extractors.items():
            _check_allowed_keys(ext_cfg, _ALLOWED_EXTRACTOR_KEYS, f"recipe.extractors.{ext_name}")
            ext_type = ext_cfg.get("type")
            if ext_type not in _ALLOWED_EXTRACTOR_TYPES:
                raise RecipeValidationError(
                    f"recipe.extractors.{ext_name}.type invalid: {ext_type!r}"
                )
            if ext_type == "regex" and ext_cfg.get("query"):
                try:
                    validate_safe_regex(ext_cfg["query"])
                except ValueError as exc:
                    raise RecipeValidationError(
                        f"recipe.extractors.{ext_name}.query invalid regex: {exc}"
                    ) from exc

        writes = data.get("writes", {})
        if not isinstance(writes, dict):
            raise RecipeValidationError("recipe.writes must be an object")
        for w_name, w_cfg in writes.items():
            _check_allowed_keys(w_cfg, _ALLOWED_WRITE_KEYS, f"recipe.writes.{w_name}")

        return cls(
            name=name,
            version=data["version"].strip(),
            tier=tier,
            description=data["description"].strip(),
            fingerprint=dict(fp),
            transport=dict(tr),
            auth=dict(auth),
            extractors={k: dict(v) for k, v in extractors.items()},
            writes={k: dict(v) for k, v in writes.items()},
        )

    @classmethod
    def from_json_file(cls, path: Path | str) -> DriverRecipe:
        raw = Path(path).read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RecipeValidationError(f"Malformed JSON in recipe {path}: {exc}") from exc
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "tier": self.tier,
            "description": self.description,
            "fingerprint": self.fingerprint,
            "transport": self.transport,
            "auth": self.auth,
            "extractors": self.extractors,
            "writes": self.writes,
        }


@dataclass
class ProbeMatch:
    name: str
    kind: str  # "recipe" | "python_driver"
    confidence: float
    score: float
    tier: str
    reasons: list[str] = field(default_factory=list)
    recipe: DriverRecipe | None = field(default=None, repr=False)
    driver_module: Any = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "confidence": round(self.confidence, 4),
            "score": round(self.score, 2),
            "tier": self.tier,
            "reasons": list(self.reasons),
        }


def run_declarative_extractor(
    extractor_cfg: dict[str, Any],
    body_text: str,
    *,
    validator: SchemaValidator | None = None,
) -> Any:
    """Execute a single declarative extractor pipeline against response text."""
    ext_type = extractor_cfg["type"]
    query = str(extractor_cfg.get("query", "") or "")
    result: Any

    if ext_type == "js_var":
        parser = JsLiteralParser()
        vars_map = parser.parse_vars(body_text)
        if not query or query == "*":
            result = vars_map
        else:
            result = vars_map.get(query)
    elif ext_type == "css":
        nodes = DomExtractor.select(body_text, query)
        result = [
            {"tag": n.tag, "attrs": dict(n.attrs), "text": n.text}
            for n in nodes
        ]
    elif ext_type == "html_table":
        result = DomExtractor.extract_tables(body_text, selector=query or None)
    elif ext_type == "jsonpath":
        parsed = json.loads(body_text)
        result = JsonPathExtractor.extract(parsed, query or "$")
    elif ext_type == "regex":
        try:
            validate_safe_regex(query)
        except ValueError as exc:
            raise RecipeValidationError(f"Unsafe or invalid regex extractor query: {exc}") from exc
        matches = re.findall(query, body_text[:MAX_REGEX_SCAN_CHARS], flags=re.MULTILINE)
        result = matches
    elif ext_type == "form":
        forms = DomExtractor.extract_forms(body_text)
        if query.isdigit():
            idx = int(query)
            result = forms[idx] if idx < len(forms) else {}
        elif query:
            result = next((f for f in forms if f.get("name") == query or f.get("id") == query), {})
        else:
            result = forms
    elif ext_type == "markdown":
        result = DomExtractor.html_to_markdown(body_text)
    else:
        raise RecipeValidationError(f"Unsupported extractor type: {ext_type!r}")

    schema = extractor_cfg.get("schema")
    if schema:
        val = validator or SchemaValidator()
        val.validate(result, schema)
    return result


class UniversalDriverRegistry:
    """Registry of declarative JSON recipes and built-in Python switch drivers."""

    def __init__(
        self,
        *,
        recipes_dir: Path | str | None = None,
        load_builtin_python_drivers: bool = True,
    ) -> None:
        self._recipes: dict[str, DriverRecipe] = {}
        self._python_drivers: dict[str, Any] = {}
        self.recipes_dir = (
            Path(recipes_dir)
            if recipes_dir is not None
            else Path(__file__).resolve().parent / "recipes"
        )
        if self.recipes_dir.is_dir():
            self.load_recipes_dir(self.recipes_dir)
        if load_builtin_python_drivers:
            self._register_builtin_python_drivers()

    def load_recipes_dir(self, directory: Path | str) -> int:
        count = 0
        for p in sorted(Path(directory).glob("*.json")):
            recipe = DriverRecipe.from_json_file(p)
            self._recipes[recipe.name] = recipe
            count += 1
        return count

    def register_recipe(self, recipe: DriverRecipe) -> None:
        self._recipes[recipe.name] = recipe

    def register_python_driver(self, name: str, module_or_driver: Any) -> None:
        self._python_drivers[name] = module_or_driver

    def _register_builtin_python_drivers(self) -> None:
        # Standalone package ships declarative JSON recipes only; custom Python drivers can be registered via register_python_driver().
        return None

    def get_recipe(self, name: str) -> DriverRecipe:
        if name not in self._recipes:
            raise KeyError(f"Unknown recipe: {name!r}")
        return self._recipes[name]

    def get_python_driver(self, name: str) -> Any:
        if name not in self._python_drivers:
            raise KeyError(f"Unknown Python driver: {name!r}")
        return self._python_drivers[name]

    def list_drivers(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for name in sorted(self._recipes):
            r = self._recipes[name]
            out.append(
                {
                    "name": r.name,
                    "kind": "recipe",
                    "version": r.version,
                    "tier": r.tier,
                    "description": r.description,
                    "extractors": sorted(r.extractors.keys()),
                    "writes": sorted(r.writes.keys()),
                }
            )
        for name in sorted(self._python_drivers):
            mod = self._python_drivers[name]
            out.append(
                {
                    "name": name,
                    "kind": "python_driver",
                    "version": getattr(mod, "VERSION", "builtin"),
                    "tier": "http",
                    "description": (getattr(mod, "__doc__", "") or "").splitlines()[0].strip()
                    if getattr(mod, "__doc__", "")
                    else f"Built-in Python driver {name}",
                    "extractors": [],
                    "writes": [],
                }
            )
        return out

    @staticmethod
    def _extract_response_fields(resp: Any) -> tuple[int | None, dict[str, str], str]:
        status = getattr(resp, "status", None)
        raw_hdrs = getattr(resp, "headers", None) or {}
        if isinstance(raw_hdrs, dict):
            hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
        else:
            hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs}
        body = getattr(resp, "text", None)
        if body is None:
            body = getattr(resp, "body", "")
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        return status, hdrs, str(body or "")

    @staticmethod
    def _score_recipe(
        recipe: DriverRecipe,
        status: int | None,
        headers: dict[str, str],
        body: str,
    ) -> ProbeMatch | None:
        fp = recipe.fingerprint
        if not fp:
            return None

        reasons: list[str] = []
        hits = 0
        checks = 0
        body_low = body.lower()

        status_in = fp.get("status_in")
        if status_in:
            checks += 1
            if status in status_in:
                hits += 1
                reasons.append(f"status={status}")
            else:
                return None

        headers_contain = fp.get("headers_contain") or {}
        for hk, hv in headers_contain.items():
            checks += 1
            actual = headers.get(str(hk).lower(), "")
            if str(hv).lower() in actual.lower():
                hits += 1
                reasons.append(f"header:{hk}~={hv}")

        body_all = fp.get("body_all") or []
        for needle in body_all:
            checks += 1
            if str(needle).lower() not in body_low:
                return None
            hits += 1
            reasons.append(f"body_all:{needle}")

        body_any = fp.get("body_any") or []
        any_matched = False
        if body_any:
            checks += 1
            for needle in body_any:
                if str(needle).lower() in body_low:
                    hits += 1
                    any_matched = True
                    reasons.append(f"body_any:{needle}")
                    break

        title_regex = fp.get("title_regex") or ""
        title_matched = False
        if title_regex:
            checks += 1
            meta = DomExtractor.extract_meta(body)
            title = meta.get("title", "")
            if title and re.search(title_regex, title, re.I):
                hits += 1
                title_matched = True
                reasons.append(f"title~={title_regex}")

        # Must have at least one positive content/header signal beyond status alone
        content_signals = sum(
            1 for r in reasons if not r.startswith("status=")
        )
        if content_signals == 0:
            return None

        weight = float(fp.get("weight", 50))
        ratio = hits / max(1, checks)
        confidence = min(1.0, round(ratio * (0.65 + 0.35 * min(weight, 100.0) / 100.0), 4))
        score = round(confidence * weight, 2)
        if not any_matched and not title_matched and not headers_contain and not body_all:
            return None

        return ProbeMatch(
            name=recipe.name,
            kind="recipe",
            confidence=confidence,
            score=score,
            tier=recipe.tier,
            reasons=reasons,
            recipe=recipe,
        )

    def auto_probe(
        self,
        transport: Any,
        target: str | None = None,
    ) -> list[ProbeMatch]:
        """Probe target via ``transport`` and return confidence-ranked matches."""
        del target  # transport is already bound to target (or accepts paths)
        cache: dict[str, tuple[int | None, dict[str, str], str]] = {}

        def _fetch_path(path: str) -> tuple[int | None, dict[str, str], str] | None:
            if path in cache:
                return cache[path]
            try:
                resp = transport.get(path)
            except Exception:
                return None
            extracted = self._extract_response_fields(resp)
            cache[path] = extracted
            return extracted

        matches: list[ProbeMatch] = []

        # Probe declarative recipes
        for recipe in self._recipes.values():
            probe_path = str(recipe.fingerprint.get("probe_path") or "/")
            fetched = _fetch_path(probe_path)
            if fetched is None:
                continue
            status, headers, body = fetched
            match = self._score_recipe(recipe, status, headers, body)
            if match is not None:
                matches.append(match)

        # Probe built-in Python drivers against root "/"
        root_fetched = _fetch_path("/")
        if root_fetched is not None:
            _st, _hdrs, root_body = root_fetched
            for drv_name, mod in self._python_drivers.items():
                matcher = getattr(mod, "matches_login_page", None)
                if callable(matcher):
                    try:
                        if matcher(root_body):
                            matches.append(
                                ProbeMatch(
                                    name=drv_name,
                                    kind="python_driver",
                                    confidence=0.88,
                                    score=82.0,
                                    tier="http",
                                    reasons=["python_driver:matches_login_page"],
                                    driver_module=mod,
                                )
                            )
                    except Exception:
                        pass

        matches.sort(key=lambda m: (m.score, m.confidence, m.name), reverse=True)
        return matches
