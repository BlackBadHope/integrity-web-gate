"""Unified Swiss-Army Web Driver Engine & Transactional ``integrity-web-gate-plan/v2`` Executor.

Combines:
- Tier 1: ``UniversalTransport`` (RawSocket + TLS + CookieJar + Cassette Record/Replay)
- Tier 2: ``UniversalDriverRegistry`` + declarative ``DriverRecipe`` + safe ``parsers``
- Tier 3: Optional lazy ``BrowserEscalationAdapter`` (Playwright/CDP)
- Cross-cutting: ``NetworkPolicy``, ``SecretScrubber``, ``ChallengeDetector``,
  ``TelemetryLogger``, ``DeviceLock``, ``GoVerifier``.
"""
from __future__ import annotations

import hashlib
import json
import re
import tempfile
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .browser_adapter import BrowserConfig, BrowserEscalationAdapter
from .parsers import DomExtractor, SchemaValidator
from .recipes import (
    DriverRecipe,
    ProbeMatch,
    UniversalDriverRegistry,
    run_declarative_extractor,
)
from .security import (
    ChallengeDetector,
    DeviceLock,
    GoVerifier,
    NetworkPolicy,
    PathJail,
    SecretScrubber,
    SecurityPolicyError,
)
from .telemetry import TelemetryLogger
from .transport import (
    CassetteRecorder,
    CassetteReplayTransport,
    CookieJar,
    HttpResponse,
    UniversalTransport,
)


class PreimageDriftError(RuntimeError):
    """Raised when live target state drifted between ``plan_write`` and ``apply_write``."""


class WriteGuardError(SecurityPolicyError):
    """Raised when an anti-self-lockout or form-check guard refuses a write."""


class WriteApplyError(RuntimeError):
    """Raised when a mutating request fails positive response or post-verify checks."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


_TEMPLATE_TOKEN_RE = re.compile(r"\{\{([A-Za-z0-9_.-]+)\}\}|\{([A-Za-z0-9_.-]+)\}")


def _render_template(obj: Any, params: dict[str, Any]) -> Any:
    """Safely render ``{key}`` / ``{{key}}`` placeholders in a single pass (no chained expansion)."""
    if isinstance(obj, str):
        def _replace(match: re.Match[str]) -> str:
            key = match.group(1) if match.group(1) is not None else match.group(2)
            if key not in params:
                raise WriteGuardError(f"Missing template parameter: {key!r}")
            return str(params[key])

        return _TEMPLATE_TOKEN_RE.sub(_replace, obj)
    if isinstance(obj, dict):
        return {k: _render_template(v, params) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_render_template(v, params) for v in obj]
    return obj


def _parse_port_spec(val: Any) -> set[int]:
    """Parse int, comma-separated list, range ('20-28'), or iterable into port integers."""
    ports: set[int] = set()
    if val is None or isinstance(val, bool):
        return ports
    if isinstance(val, int):
        ports.add(val)
        return ports
    if isinstance(val, (list, tuple, set)):
        for item in val:
            ports.update(_parse_port_spec(item))
        return ports
    if isinstance(val, str):
        for part in val.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a_str, _, b_str = part.partition("-")
                a_str, b_str = a_str.strip(), b_str.strip()
                if a_str.isdigit() and b_str.isdigit():
                    a, b = int(a_str), int(b_str)
                    if a <= b and (b - a) <= 1024:
                        ports.update(range(a, b + 1))
            elif part.isdigit():
                ports.add(int(part))
    return ports


_PORT_PARAM_KEYS = frozenset({"port", "ports", "port_f", "port_t", "testport"})


def _collect_plan_ports(guards: dict[str, Any], requests: list[dict[str, Any]]) -> set[int]:
    """Collect all target port numbers from guard params and rendered request bodies."""
    found: set[int] = set()
    params = guards.get("params") or {}
    if isinstance(params, dict):
        for k, v in params.items():
            if str(k).lower() in _PORT_PARAM_KEYS:
                found.update(_parse_port_spec(v))
    for req in requests:
        if not isinstance(req, dict):
            continue
        body = req.get("body")
        if isinstance(body, dict):
            for k, v in body.items():
                if str(k).lower() in _PORT_PARAM_KEYS:
                    found.update(_parse_port_spec(v))
        elif isinstance(body, str) and "=" in body:
            for k, vals in urllib.parse.parse_qs(body, keep_blank_values=True).items():
                if str(k).lower() in _PORT_PARAM_KEYS:
                    for v in vals:
                        found.update(_parse_port_spec(v))
    return found


class SwissArmyDriver:
    """Unified high-level entry point across Tier 1 (HTTP), Tier 2 (Recipes), Tier 3 (Browser)."""

    def __init__(
        self,
        target: str | None = None,
        *,
        policy: NetworkPolicy | None = None,
        scrubber: SecretScrubber | None = None,
        telemetry: TelemetryLogger | None = None,
        registry: UniversalDriverRegistry | None = None,
        recipe: DriverRecipe | str | None = None,
        browser_config: BrowserConfig | None = None,
        transport: UniversalTransport | CassetteReplayTransport | None = None,
        cassette_recorder: CassetteRecorder | None = None,
        lock_dir: Path | str | None = None,
        timeout_s: float = 15.0,
        allow_loopback: bool = False,
        allow_private: bool = True,
        verify_tls: bool = True,
        insecure_tls: bool = False,
        keep_alive: bool = False,
    ) -> None:
        self.scrubber = scrubber if scrubber is not None else SecretScrubber()
        self.policy = (
            policy
            if policy is not None
            else NetworkPolicy(allow_loopback=allow_loopback, allow_private=allow_private)
        )
        self.telemetry = (
            telemetry
            if telemetry is not None
            else TelemetryLogger(scrubber=self.scrubber)
        )
        self.registry = registry if registry is not None else UniversalDriverRegistry()
        self.browser_config = browser_config or BrowserConfig()
        self.lock_dir = Path(lock_dir) if lock_dir is not None else Path(tempfile.gettempdir()) / "integrity_web_gate_locks"
        self.timeout_s = float(timeout_s)
        self.target_str = target or ""

        self._recipe: DriverRecipe | None = None
        if isinstance(recipe, DriverRecipe):
            self._recipe = recipe
        elif isinstance(recipe, str) and recipe:
            self._recipe = self.registry.get_recipe(recipe)

        self._cassette_recorder = cassette_recorder
        self._cassette_save_path: Path | None = None
        self._browser: BrowserEscalationAdapter | None = None
        self.cookie_jar = CookieJar(scrubber=self.scrubber)

        if transport is not None:
            self.transport: UniversalTransport | CassetteReplayTransport = transport
            if hasattr(transport, "cookie_jar") and transport.cookie_jar is not None:
                self.cookie_jar = transport.cookie_jar
            if not self.target_str and hasattr(transport, "target"):
                self.target_str = transport.target.origin
        elif target:
            self.transport = UniversalTransport(
                target,
                policy=self.policy,
                scrubber=self.scrubber,
                cookie_jar=self.cookie_jar,
                telemetry=self.telemetry,
                cassette=self._cassette_recorder,
                default_deadline_s=self.timeout_s,
                verify_tls=verify_tls,
                insecure_tls=insecure_tls,
                keep_alive=keep_alive,
                profile_name=self._recipe.name if self._recipe else "generic",
            )
        else:
            # Offline / replay-to-be-attached mode
            self.transport = CassetteReplayTransport(
                [],
                policy=self.policy,
                scrubber=self.scrubber,
                cookie_jar=self.cookie_jar,
                telemetry=self.telemetry,
            )

    @property
    def active_recipe(self) -> DriverRecipe | None:
        return self._recipe

    # ---- Tier 1 & Tier 2 operations ----

    def probe(self) -> list[ProbeMatch]:
        """Auto-fingerprint target against all declarative recipes and Python drivers."""
        matches = self.registry.auto_probe(self.transport, self.target_str)
        if matches and self._recipe is None and matches[0].recipe is not None:
            self._recipe = matches[0].recipe
        return matches

    def fetch(
        self,
        path: str = "/",
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, Any] | list[tuple[str, Any]] | None = None,
        json_body: Any | None = None,
        allow_action: bool = False,
        deadline_s: float | None = None,
    ) -> HttpResponse:
        """Execute a policy-checked, challenge-checked HTTP request."""
        resp = self.transport.request(
            method.upper(),
            path,
            headers=headers,
            data=data,
            json_body=json_body,
            allow_action=allow_action,
            deadline_s=deadline_s or self.timeout_s,
            check_challenge=True,
        )
        return resp

    def extract(
        self,
        extractor_name: str | None = None,
        *,
        recipe_name: str | None = None,
        path: str | None = None,
        ext_type: str | None = None,
        query: str = "",
        schema: dict[str, Any] | None = None,
    ) -> Any:
        """Run a named recipe extractor or an ad-hoc declarative extractor."""
        if extractor_name:
            rec = self._resolve_recipe(recipe_name)
            if extractor_name not in rec.extractors:
                raise KeyError(
                    f"Extractor {extractor_name!r} not found in recipe {rec.name!r}"
                )
            cfg = dict(rec.extractors[extractor_name])
            req_path = path or cfg.get("path") or "/"
            req_method = str(cfg.get("method") or "GET").upper()
        else:
            if not ext_type:
                raise ValueError("Provide either extractor_name or ext_type")
            req_path = path or "/"
            req_method = "GET"
            cfg = {
                "path": req_path,
                "method": req_method,
                "type": ext_type,
                "query": query,
            }
            if schema is not None:
                cfg["schema"] = schema

        resp = self.fetch(req_path, method=req_method)
        return run_declarative_extractor(cfg, resp.text, validator=SchemaValidator())

    # ---- Transactional integrity-web-gate-plan/v2 engine ----

    def _resolve_recipe(self, recipe_name: str | None) -> DriverRecipe:
        if recipe_name:
            return self.registry.get_recipe(recipe_name)
        if self._recipe is not None:
            return self._recipe
        matches = self.probe()
        for m in matches:
            if m.recipe is not None:
                self._recipe = m.recipe
                return m.recipe
        raise ValueError("No active recipe; specify recipe_name or probe() a matching target")

    def plan_write(
        self,
        write_name: str,
        params: dict[str, Any],
        *,
        recipe_name: str | None = None,
        uplink_ports: tuple[int, ...] | list[int] = (),
        out_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Build a canonical ``integrity-web-gate-plan/v2`` JSON plan with live preimage & rollback."""
        rec = self._resolve_recipe(recipe_name)
        if write_name not in rec.writes:
            raise KeyError(f"Write template {write_name!r} not found in recipe {rec.name!r}")
        wcfg = rec.writes[write_name]

        # 1. Pre-read live preimage
        pre_read_cfg = wcfg.get("pre_read") or {}
        pre_extractor = pre_read_cfg.get("extractor")
        preimage: Any = None
        if pre_extractor:
            preimage = self.extract(pre_extractor, recipe_name=rec.name)
        preimage_sha = _canonical_sha256(preimage)

        # 2. Optional live form check
        form_check_cfg = wcfg.get("form_check") or {}
        form_check_result: dict[str, Any] = {"checked": False}
        req_tmpl = wcfg.get("request_template") or {}
        rendered_req = _render_template(req_tmpl, params)
        if form_check_cfg.get("path"):
            fresp = self.fetch(form_check_cfg["path"], method="GET")
            forms = DomExtractor.extract_forms(fresp.text)
            fname = form_check_cfg.get("form_name", "")
            matched_form = next(
                (f for f in forms if f["name"] == fname or f["id"] == fname),
                forms[0] if forms else None,
            )
            if matched_form is None:
                raise WriteGuardError(
                    f"form_check failed: form {fname!r} not found at {form_check_cfg['path']!r}"
                )
            req_body = rendered_req.get("body")
            if isinstance(req_body, dict):
                known = set(matched_form.get("fields", []))
                unknown_fields = [k for k in req_body if k not in known]
                if unknown_fields:
                    raise WriteGuardError(
                        f"form_check failed: unknown fields {unknown_fields!r} not in form {matched_form['name']!r}"
                    )
            form_check_result = {
                "checked": True,
                "path": form_check_cfg["path"],
                "form_name": matched_form["name"],
                "fields": matched_form["fields"],
            }

        # 3. Guards & rollback template
        guards = dict(wcfg.get("guards") or {})
        guards["uplink_ports"] = sorted(int(p) for p in uplink_ports)
        guards["params"] = self.scrubber.scrub_obj(dict(params))

        expected = dict(wcfg.get("expected") or {"status_in": [200], "non_empty_body": True})
        rb_tmpl = wcfg.get("rollback_template") or {}
        rollback_reqs = [_render_template(rb_tmpl, params)] if rb_tmpl else []

        plan: dict[str, Any] = {
            "plan_version": "integrity-web-gate-plan/v2",
            "created_utc": _utc_now_iso(),
            "target": self.target_str,
            "recipe": rec.name,
            "write_name": write_name,
            "pre_read_extractor": pre_extractor,
            "preimage": preimage,
            "preimage_sha256": preimage_sha,
            "form_check": form_check_result,
            "guards": guards,
            "requests": [rendered_req],
            "expected": expected,
            "rollback": rollback_reqs,
        }

        if out_path is not None:
            p = Path(out_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")

        return plan

    def apply_write(
        self,
        plan: dict[str, Any],
        *,
        owner_go: str | None = None,
        env: dict[str, str] | None = None,
        out_dir: Path | str | None = None,
        allow_uplink: bool = False,
        strict_binding: bool = False,
        require_env_go: bool = False,
    ) -> dict[str, Any]:
        """Execute a ``integrity-web-gate-plan/v2`` plan with GO gate, DeviceLock, drift check, guards, post-verify & rollback."""
        if not isinstance(plan, dict) or plan.get("plan_version") != "integrity-web-gate-plan/v2":
            raise ValueError("apply_write requires a valid 'integrity-web-gate-plan/v2' plan")

        # 1. Validate plan target matches active driver target & enforce bound Owner GO
        plan_target = plan.get("target")
        if self.target_str and plan_target and str(plan_target).strip() != str(self.target_str).strip():
            raise WriteGuardError(
                f"Plan target {plan_target!r} does not match active driver target {self.target_str!r}"
            )
        raw_target = str(plan_target or self.target_str or "default")
        target_host = urllib.parse.urlsplit(raw_target).hostname or raw_target
        plan_sha256 = str(
            plan.get("plan_sha256")
            or plan.get("preimage_sha256")
            or _canonical_sha256(plan)
        )
        go_info = GoVerifier.verify(
            owner_go,
            env=env,
            target_host=target_host,
            plan_sha256=plan_sha256,
            strict_binding=strict_binding,
            require_env_go=require_env_go,
        )

        # 2. Compute DeviceLock slug
        lock_slug = hashlib.sha256(raw_target.encode("utf-8")).hexdigest()[:16]

        with DeviceLock(lock_slug, lock_root=self.lock_dir):
            recipe_name = str(plan.get("recipe") or "")
            pre_extractor = plan.get("pre_read_extractor")
            guards = plan.get("guards") or {}

            # 3. Re-read live preimage and refuse on drift
            if pre_extractor and guards.get("require_preimage_match", True):
                live_preimage = self.extract(pre_extractor, recipe_name=recipe_name)
                live_sha = _canonical_sha256(live_preimage)
                if live_sha != plan.get("preimage_sha256"):
                    raise PreimageDriftError(
                        f"Preimage drift detected: planned={plan.get('preimage_sha256')[:12]} "
                        f"live={live_sha[:12]}; refusing to apply write"
                    )

            # 4. Anti-self-lockout guards (check raw params + rendered request fields/body)
            if guards.get("forbid_uplink_ports") and not allow_uplink:
                uplinks = {int(p) for p in guards.get("uplink_ports", [])}
                targeted_ports = _collect_plan_ports(guards, list(plan.get("requests", [])))
                blocked_uplinks = sorted(targeted_ports & uplinks)
                if blocked_uplinks:
                    raise WriteGuardError(
                        f"Anti-self-lockout guard refused write to uplink port(s) {blocked_uplinks}"
                    )

            # 5. Execute single-shot mutating request(s) — ZERO blind retries
            expected = plan.get("expected") or {}
            allowed_statuses = list(expected.get("status_in") or [200])
            require_non_empty = bool(expected.get("non_empty_body", True))
            responses_summary: list[dict[str, Any]] = []

            for req in plan.get("requests", []):
                method = str(req.get("method") or "POST").upper()
                req_path = str(req.get("path") or "/")
                ctype = str(req.get("content_type") or "application/x-www-form-urlencoded").lower()
                body = req.get("body")

                if "application/json" in ctype:
                    resp = self.fetch(
                        req_path,
                        method=method,
                        json_body=body,
                        allow_action=True,
                    )
                else:
                    resp = self.fetch(
                        req_path,
                        method=method,
                        data=body,
                        allow_action=True,
                    )

                # 6. NEVER accept status=None & 0 bytes as OK!
                raw_len = len(resp.raw_bytes) if getattr(resp, "raw_bytes", None) is not None else len(resp.text)
                if resp.status is None or resp.status not in allowed_statuses:
                    raise WriteApplyError(
                        f"Write failed positive status check: status={resp.status!r} "
                        f"expected={allowed_statuses!r} bytes={raw_len}"
                    )
                if require_non_empty and raw_len == 0:
                    raise WriteApplyError(
                        f"Write returned empty 0-byte body (status={resp.status}); refusing to treat as OK"
                    )

                responses_summary.append(
                    {
                        "method": method,
                        "path": req_path,
                        "status": resp.status,
                        "bytes": raw_len,
                    }
                )

            # 7. Post-verify live state against expected postimage (fail-closed VERIFY_FAIL)
            postimage: Any = None
            if pre_extractor:
                postimage = self.extract(pre_extractor, recipe_name=recipe_name)
            postimage_sha = _canonical_sha256(postimage)

            if "postimage_equals" in expected:
                if postimage != expected["postimage_equals"]:
                    raise WriteApplyError(
                        f"VERIFY_FAIL: postimage {postimage!r} != expected {expected['postimage_equals']!r}"
                    )
            if isinstance(expected.get("postimage"), dict):
                if not isinstance(postimage, dict):
                    raise WriteApplyError(
                        f"VERIFY_FAIL: expected dict postimage, got {type(postimage).__name__}"
                    )
                for exp_k, exp_v in expected["postimage"].items():
                    if postimage.get(exp_k) != exp_v:
                        raise WriteApplyError(
                            f"VERIFY_FAIL: postimage[{exp_k!r}]={postimage.get(exp_k)!r} != expected {exp_v!r}"
                        )

            # 8. Emit immutable rollback_plan.json (preserving guards & params)
            rb_guards = dict(guards)
            rb_guards["require_preimage_match"] = True
            rb_guards["forbid_uplink_ports"] = bool(guards.get("forbid_uplink_ports", False))
            rb_guards["uplink_ports"] = list(guards.get("uplink_ports", []))
            if "params" in guards:
                rb_guards["params"] = dict(guards["params"])

            rollback_plan: dict[str, Any] = {
                "plan_version": "integrity-web-gate-plan/v2",
                "is_rollback": True,
                "created_utc": _utc_now_iso(),
                "target": plan.get("target"),
                "recipe": recipe_name,
                "write_name": f"rollback:{plan.get('write_name', '')}",
                "pre_read_extractor": pre_extractor,
                "preimage": postimage,
                "preimage_sha256": postimage_sha,
                "guards": rb_guards,
                "requests": list(plan.get("rollback", [])),
                "expected": expected,
                "rollback": list(plan.get("requests", [])),
            }

            rollback_path_str: str | None = None
            if out_dir is not None:
                out_root = Path(out_dir)
                out_root.mkdir(parents=True, exist_ok=True)
                rb_path = PathJail.safe_join(out_root, "rollback_plan.json")
                rb_path.write_text(
                    json.dumps(rollback_plan, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
                rollback_path_str = str(rb_path)

            return {
                "ok": True,
                "applied_utc": _utc_now_iso(),
                "go": go_info,
                "responses": responses_summary,
                "preimage_sha256": plan.get("preimage_sha256"),
                "postimage": postimage,
                "postimage_sha256": postimage_sha,
                "rollback_plan": rollback_plan,
                "rollback_plan_path": rollback_path_str,
            }

    # ---- Tier 3 Browser Escalation ----

    def escalate_to_browser(
        self,
        *,
        config: BrowserConfig | None = None,
        action_deny: tuple[str, ...] = (),
    ) -> BrowserEscalationAdapter:
        """Create/return a Tier-3 BrowserEscalationAdapter sharing policy, scrubber & cookies."""
        if self._browser is None:
            deny = list(action_deny)
            if self._recipe is not None:
                deny.extend(self._recipe.transport.get("action_deny", []))
            self._browser = BrowserEscalationAdapter(
                config=config or self.browser_config,
                policy=self.policy,
                scrubber=self.scrubber,
                challenge_detector=ChallengeDetector,
                action_deny=deny,
            )
        if self.target_str:
            self._browser.escalate_from_http(self.cookie_jar, self.target_str)
        return self._browser

    # ---- Cassette Record & Replay ----

    def record_cassette(self, cassette_path: Path | str) -> CassetteRecorder:
        """Attach a CassetteRecorder to the active transport (saved on ``save_cassette`` / ``close``)."""
        rec = CassetteRecorder(scrubber=self.scrubber)
        self._cassette_recorder = rec
        self._cassette_save_path = Path(cassette_path)
        if isinstance(self.transport, UniversalTransport):
            self.transport.cassette = rec
        return rec

    def save_cassette(self, cassette_path: Path | str | None = None) -> Path | None:
        target_path = Path(cassette_path) if cassette_path is not None else self._cassette_save_path
        if self._cassette_recorder is not None and target_path is not None:
            return self._cassette_recorder.save(target_path)
        return None

    def replay_cassette(
        self,
        cassette_path: Path | str,
        *,
        fault: str | None = None,
        strict_order: bool = False,
    ) -> CassetteReplayTransport:
        """Switch the driver to deterministic offline CassetteReplayTransport."""
        self.transport.close()
        replay = CassetteReplayTransport(
            cassette_path,
            policy=self.policy,
            scrubber=self.scrubber,
            cookie_jar=self.cookie_jar,
            telemetry=self.telemetry,
            fault=fault,
            strict_order=strict_order,
        )
        self.transport = replay
        return replay

    def close(self) -> None:
        if self._cassette_recorder is not None and self._cassette_save_path is not None:
            try:
                self._cassette_recorder.save(self._cassette_save_path)
            except Exception:
                pass
        if self._browser is not None:
            self._browser.close()
            self._browser = None
        if self.transport is not None:
            self.transport.close()

    def __enter__(self) -> SwissArmyDriver:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
