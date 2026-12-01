"""Unified CLI for Integrity Web Gate (`integrity-web-gate` / `webdrv`).

Subcommands:
  doctor, recipes, probe, fetch, extract, learn, fleet, plan, apply, record, replay, mcp

Exit codes:
  0  OK
  3  Transport / unknown error
  4  Auth failed (emits AUTH_MARK)
  5  Policy / GO / guard / drift refused
  6  CAPTCHA / anti-bot challenge blocked (fail-closed)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import platform
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .async_engine import AsyncFleetRunner, AsyncUniversalTransport, FleetTask
from .browser_adapter import BrowserPolicyBlockedError, playwright_available
from .engine import (
    PreimageDriftError,
    SwissArmyDriver,
    WriteApplyError,
    WriteGuardError,
)
from .mcp_server import main as mcp_main
from .parsers import ExtractionSchemaError, ParseLimitError
from .recipe_learner import RecipeLearner
from .recipes import RecipeValidationError, UniversalDriverRegistry
from .security import (
    ChallengeBlockedError,
    GoRequiredError,
    LockoutBlockedError,
    NetworkPolicy,
    SecretScrubber,
    SecurityPolicyError,
)
from .transport import AuthRejectedError, TransportError

EXIT_OK = 0
EXIT_TRANSPORT = 3
EXIT_AUTH_FAIL = 4
EXIT_POLICY_REFUSED = 5
EXIT_CHALLENGE_BLOCKED = 6
_MAX_JSON_FILE_BYTES = 20 * 1024 * 1024


def _read_bounded_file(path: str | Path, *, label: str = "file") -> str:
    p = Path(path)
    size = p.stat().st_size
    if size > _MAX_JSON_FILE_BYTES:
        raise ParseLimitError(
            f"{label} {p.name!r} exceeds maximum allowed size ({size} > {_MAX_JSON_FILE_BYTES} bytes)"
        )
    return p.read_text(encoding="utf-8")


def _check_file_size(path: str | Path, *, label: str = "file") -> None:
    p = Path(path)
    if p.is_file():
        size = p.stat().st_size
        if size > _MAX_JSON_FILE_BYTES:
            raise ParseLimitError(
                f"{label} {p.name!r} exceeds maximum allowed size ({size} > {_MAX_JSON_FILE_BYTES} bytes)"
            )


def _emit(payload: Any, *, as_json: bool = False) -> None:
    if as_json or isinstance(payload, (dict, list)):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(str(payload))


def _parse_kv_pairs(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected key=value, got {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _build_driver_from_args(args: argparse.Namespace) -> SwissArmyDriver:
    return SwissArmyDriver(
        getattr(args, "target", None),
        recipe=getattr(args, "recipe", None),
        timeout_s=float(getattr(args, "timeout", 15.0)),
        allow_loopback=bool(getattr(args, "allow_loopback", False)),
        allow_private=not bool(getattr(args, "no_private", False)),
        insecure_tls=bool(getattr(args, "insecure_tls", False)),
    )


def _cmd_doctor(args: argparse.Namespace) -> int:
    reg = UniversalDriverRegistry()
    drivers = reg.list_drivers()
    info = {
        "ok": True,
        "package": "integrity-web-gate",
        "version": __version__,
        "python": platform.python_version(),
        "platform": sys.platform,
        "tier1_http": "stdlib-ready",
        "tier2_recipes": sum(1 for d in drivers if d["kind"] == "recipe"),
        "tier3_playwright_available": playwright_available(),
        "mcp_stdio": "ready",
        "recipes_dir": str(reg.recipes_dir),
    }
    if getattr(args, "json", False):
        _emit(info, as_json=True)
    else:
        print(
            f"integrity-web-gate {info['version']} doctor: OK "
            f"(Python {info['python']}, {info['platform']})"
        )
        print(f"  Tier 1 HTTP/TLS : {info['tier1_http']} (zero mandatory dependencies)")
        print(f"  Tier 2 Recipes  : {info['tier2_recipes']} built-in declarative JSON recipes")
        print(
            f"  Tier 3 Browser  : playwright="
            f"{'available' if info['tier3_playwright_available'] else 'not installed (optional)'}"
        )
        print(f"  MCP Server      : {info['mcp_stdio']} (integrity-web-gate-mcp)")
    return EXIT_OK


def _cmd_recipes(args: argparse.Namespace) -> int:
    reg = UniversalDriverRegistry()
    drivers = reg.list_drivers()
    if args.json:
        _emit(drivers, as_json=True)
    else:
        for d in drivers:
            print(f"{d['name']:24s} [{d['tier']:7s}] - {d['description']}")
    return EXIT_OK


def _cmd_probe(args: argparse.Namespace) -> int:
    with _build_driver_from_args(args) as drv:
        matches = drv.probe()
        data = [m.to_dict() for m in matches]
        if args.json:
            _emit({"target": args.target, "matches": data}, as_json=True)
        else:
            if not data:
                print(f"No matching recipes for {args.target}")
            for m in data:
                print(
                    f"{m['name']:24s} conf={m['confidence']:.2f} "
                    f"score={m['score']:.1f} ({', '.join(m['reasons'])})"
                )
    return EXIT_OK


def _cmd_fetch(args: argparse.Namespace) -> int:
    with _build_driver_from_args(args) as drv:
        resp = drv.fetch(args.path, method=args.method, allow_action=args.allow_action)
        out = {
            "url": resp.url,
            "status": resp.status,
            "bytes": len(resp.raw_bytes),
            "headers": drv.scrubber.scrub_headers(resp.headers),
            "body": resp.text if not args.summary_only else resp.text[:512],
        }
        if args.json:
            _emit(out, as_json=True)
        else:
            print(f"HTTP {resp.status} ({len(resp.raw_bytes)} bytes) {resp.url}")
            if not args.summary_only:
                print(resp.text)
    return EXIT_OK


def _cmd_extract(args: argparse.Namespace) -> int:
    with _build_driver_from_args(args) as drv:
        result = drv.extract(
            args.extractor,
            recipe_name=args.recipe,
            path=args.path,
            ext_type=args.type,
            query=args.query or "",
        )
        _emit(result, as_json=args.json or not isinstance(result, str))
    return EXIT_OK


def _cmd_learn(args: argparse.Namespace) -> int:
    with _build_driver_from_args(args) as drv:
        learner = RecipeLearner()
        recipe_dict = learner.learn_from_url(
            drv,
            name=args.name,
            path=args.path,
            description=args.description or "",
        )
        saved_path = None
        if args.out:
            saved = learner.save_recipe(recipe_dict, args.out)
            saved_path = str(saved)
        out = {
            "ok": True,
            "name": recipe_dict["name"],
            "saved_path": saved_path,
            "recipe": recipe_dict,
        }
        _emit(out, as_json=True)
    return EXIT_OK


def _cmd_fleet(args: argparse.Namespace) -> int:
    urls: list[str] = list(args.urls or [])
    if args.urls_file:
        text = _read_bounded_file(args.urls_file, label="urls_file")
        for line in text.splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                urls.append(s)
    if not urls:
        raise ValueError("fleet requires at least one URL argument or --urls-file")

    policy = NetworkPolicy(
        allow_loopback=bool(args.allow_loopback),
        allow_private=not bool(args.no_private),
    )

    async def _run() -> dict[str, Any]:
        transport = AsyncUniversalTransport(
            policy=policy,
            default_deadline_s=float(args.timeout),
            insecure_tls=bool(args.insecure_tls),
        )
        runner = AsyncFleetRunner(
            transport,
            max_concurrency=max(1, min(int(args.concurrency), 200)),
        )
        tasks = [FleetTask(task_id=f"t{i}", url=u, method=args.method) for i, u in enumerate(urls)]
        results, summary = await runner.run(tasks)
        await transport.close()
        return {
            "summary": {
                "total": summary.total_tasks,
                "succeeded": summary.ok_count,
                "failed": summary.error_count,
                "duration_s": round(summary.total_s, 4),
                "req_per_sec": round(summary.req_per_sec, 1),
            },
            "results": [
                {
                    "task_id": r.task_id,
                    "url": r.url,
                    "ok": r.ok,
                    "status": r.status,
                    "bytes": len(r.response.raw_bytes) if r.response is not None else 0,
                    "elapsed_ms": round(r.latency_ms, 2),
                    "error": r.error,
                }
                for r in results
            ],
        }

    payload = asyncio.run(_run())
    _emit(payload, as_json=True)
    return EXIT_OK


def _cmd_plan(args: argparse.Namespace) -> int:
    params = _parse_kv_pairs(args.param or [])
    uplinks = [int(p) for p in (args.uplink or [])]
    with _build_driver_from_args(args) as drv:
        plan = drv.plan_write(
            args.write_name,
            params,
            recipe_name=args.recipe,
            uplink_ports=uplinks,
            out_path=args.out,
        )
        _emit(plan, as_json=True)
    return EXIT_OK


def _cmd_apply(args: argparse.Namespace) -> int:
    plan_data = json.loads(_read_bounded_file(args.plan_file, label="plan"))
    plan_target = plan_data.get("target")
    if args.target and plan_target and str(args.target).strip() != str(plan_target).strip():
        raise WriteGuardError(
            f"Target mismatch: --target {args.target!r} does not match plan['target'] {plan_target!r}"
        )
    target = args.target or plan_target
    args.target = target
    with _build_driver_from_args(args) as drv:
        res = drv.apply_write(
            plan_data,
            owner_go=args.go,
            out_dir=args.out_dir,
            allow_uplink=args.allow_uplink,
        )
        _emit(res, as_json=True)
    return EXIT_OK


def _cmd_record(args: argparse.Namespace) -> int:
    with _build_driver_from_args(args) as drv:
        drv.record_cassette(args.out)
        paths = args.paths or ["/"]
        recorded: list[dict[str, Any]] = []
        for p in paths:
            resp = drv.fetch(p, method="GET")
            recorded.append({"path": p, "status": resp.status, "bytes": len(resp.raw_bytes)})
        saved = drv.save_cassette(args.out)
        _emit({"ok": True, "cassette": str(saved), "recorded": recorded}, as_json=True)
    return EXIT_OK


def _cmd_replay(args: argparse.Namespace) -> int:
    _check_file_size(args.cassette, label="cassette")
    with SwissArmyDriver(
        allow_loopback=True,
        allow_private=True,
    ) as drv:
        drv.replay_cassette(args.cassette, fault=args.fault)
        if args.probe:
            matches = [m.to_dict() for m in drv.probe()]
            _emit({"cassette": args.cassette, "matches": matches}, as_json=True)
        elif args.type:
            res = drv.extract(path=args.path, ext_type=args.type, query=args.query or "")
            _emit(res, as_json=args.json or not isinstance(res, str))
        else:
            resp = drv.fetch(args.path, method=args.method)
            out = {
                "url": resp.url,
                "status": resp.status,
                "bytes": len(resp.raw_bytes),
                "body": resp.text,
            }
            _emit(out, as_json=True)
    return EXIT_OK


def _cmd_mcp(args: argparse.Namespace) -> int:
    mcp_argv: list[str] = []
    if args.allow_loopback:
        mcp_argv.append("--allow-loopback")
    if args.no_private:
        mcp_argv.append("--disallow-private")
    if args.insecure_tls:
        mcp_argv.append("--insecure-tls")
    if args.work_dir:
        mcp_argv.extend(["--workspace-root", args.work_dir])
    if args.timeout:
        mcp_argv.extend(["--timeout", str(args.timeout)])
    if getattr(args, "allow_writes", False):
        mcp_argv.append("--allow-writes")
    if getattr(args, "strict_go_binding", False):
        mcp_argv.append("--strict-go-binding")
    if getattr(args, "require_env_go", False):
        mcp_argv.append("--require-env-go")
    return int(mcp_main(mcp_argv))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="integrity-web-gate",
        description="Integrity Web Gate — Safe 3-Tier Web Driver & Execution Firewall CLI",
    )
    p.add_argument("--version", action="version", version=f"integrity-web-gate {__version__}")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    sub = p.add_subparsers(dest="cmd", required=False)

    def _add_common_target(sp: argparse.ArgumentParser, required: bool = True) -> None:
        sp.add_argument("target", nargs=None if required else "?", help="Target URL or host[:port]")
        sp.add_argument("--recipe", default=None, help="Recipe name")
        sp.add_argument("--timeout", type=float, default=15.0, help="Deadline in seconds")
        sp.add_argument("--allow-loopback", action="store_true", help="Allow 127.0.0.1/::1 loopback")
        sp.add_argument("--no-private", action="store_true", help="Block RFC1918 private IPs")
        sp.add_argument("--insecure-tls", action="store_true", help="Disable TLS cert verification (logged)")
        sp.add_argument("--json", action="store_true", help="Emit JSON output")

    sp_doc = sub.add_parser("doctor", help="Check runtime capabilities and available tiers")
    sp_doc.add_argument("--json", action="store_true")
    sp_doc.set_defaults(func=_cmd_doctor)

    sp_rec = sub.add_parser("recipes", help="List available built-in declarative JSON recipes")
    sp_rec.add_argument("--json", action="store_true")
    sp_rec.set_defaults(func=_cmd_recipes)

    sp_probe = sub.add_parser("probe", help="Auto-fingerprint a target against recipes")
    _add_common_target(sp_probe)
    sp_probe.set_defaults(func=_cmd_probe)

    sp_fetch = sub.add_parser("fetch", help="Fetch a path from target through the SSRF firewall")
    _add_common_target(sp_fetch)
    sp_fetch.add_argument("--path", default="/", help="Request path")
    sp_fetch.add_argument("--method", default="GET", help="HTTP method")
    sp_fetch.add_argument("--allow-action", action="store_true", help="Allow ACTION_DENY paths")
    sp_fetch.add_argument("--summary-only", action="store_true", help="Truncate body preview")
    sp_fetch.set_defaults(func=_cmd_fetch)

    sp_ext = sub.add_parser("extract", help="Extract structured data via recipe or ad-hoc parser")
    _add_common_target(sp_ext)
    sp_ext.add_argument("--extractor", default=None, help="Named extractor from recipe")
    sp_ext.add_argument("--path", default=None, help="Override path")
    sp_ext.add_argument(
        "--type",
        default=None,
        help="Ad-hoc extractor type (js_var|css|html_table|jsonpath|regex|form|markdown)",
    )
    sp_ext.add_argument("--query", default="", help="Ad-hoc extractor query")
    sp_ext.set_defaults(func=_cmd_extract)

    sp_learn = sub.add_parser("learn", help="Auto-learn a declarative JSON recipe from a live endpoint")
    _add_common_target(sp_learn)
    sp_learn.add_argument("--name", required=True, help="Recipe name (e.g. my_internal_panel)")
    sp_learn.add_argument("--path", default="/", help="Path to inspect")
    sp_learn.add_argument("--description", default="", help="Optional description")
    sp_learn.add_argument("--out", default=None, help="Save learned JSON recipe to path")
    sp_learn.set_defaults(func=_cmd_learn)

    sp_fleet = sub.add_parser("fleet", help="Run concurrent async HTTP scans across multiple URLs")
    sp_fleet.add_argument("urls", nargs="*", help="Target URLs")
    sp_fleet.add_argument("--urls-file", default=None, help="File with one URL per line")
    sp_fleet.add_argument("--method", default="GET", help="HTTP method")
    sp_fleet.add_argument("--concurrency", type=int, default=20, help="Max concurrent requests")
    sp_fleet.add_argument("--timeout", type=float, default=15.0, help="Per-request deadline in seconds")
    sp_fleet.add_argument("--allow-loopback", action="store_true", help="Allow loopback targets")
    sp_fleet.add_argument("--no-private", action="store_true", help="Block RFC1918 private IPs")
    sp_fleet.add_argument("--insecure-tls", action="store_true", help="Disable TLS cert verification")
    sp_fleet.add_argument("--json", action="store_true")
    sp_fleet.set_defaults(func=_cmd_fleet)

    sp_plan = sub.add_parser("plan", help="Create a transactional integrity-web-gate-plan/v2 JSON write plan")
    _add_common_target(sp_plan)
    sp_plan.add_argument("--write", dest="write_name", required=True, help="Named write template in recipe")
    sp_plan.add_argument("--param", action="append", default=[], help="Template parameter key=value")
    sp_plan.add_argument("--uplink", action="append", default=[], help="Protected uplink port number")
    sp_plan.add_argument("--out", default=None, help="Save plan JSON to path")
    sp_plan.set_defaults(func=_cmd_plan)

    sp_apply = sub.add_parser("apply", help="Apply a write plan with GO verification, drift check & rollback")
    sp_apply.add_argument("plan_file", help="Path to plan JSON file")
    sp_apply.add_argument("--target", default=None, help="Override target")
    sp_apply.add_argument("--go", default=None, help="Verified Owner GO token")
    sp_apply.add_argument("--out-dir", default=None, help="Directory to write rollback_plan.json")
    sp_apply.add_argument("--allow-uplink", action="store_true", help="Override uplink port guard")
    sp_apply.add_argument("--timeout", type=float, default=15.0)
    sp_apply.add_argument("--allow-loopback", action="store_true")
    sp_apply.add_argument("--no-private", action="store_true")
    sp_apply.add_argument("--insecure-tls", action="store_true")
    sp_apply.add_argument("--json", action="store_true")
    sp_apply.set_defaults(func=_cmd_apply)

    sp_record = sub.add_parser("record", help="Record HTTP exchanges to a scrubbed JSON cassette")
    _add_common_target(sp_record)
    sp_record.add_argument("--out", required=True, help="Output cassette JSON path")
    sp_record.add_argument("--path", dest="paths", action="append", default=[], help="Path(s) to record")
    sp_record.set_defaults(func=_cmd_record)

    sp_replay = sub.add_parser("replay", help="Replay a recorded JSON cassette offline")
    sp_replay.add_argument("cassette", help="Cassette JSON file path")
    sp_replay.add_argument("--path", default="/", help="Path to replay")
    sp_replay.add_argument("--method", default="GET")
    sp_replay.add_argument("--probe", action="store_true", help="Run auto-probe against cassette")
    sp_replay.add_argument("--type", default=None, help="Run ad-hoc extractor on replayed body")
    sp_replay.add_argument("--query", default="")
    sp_replay.add_argument("--fault", default=None, help="Optional fault injection mode")
    sp_replay.add_argument("--json", action="store_true")
    sp_replay.set_defaults(func=_cmd_replay)

    sp_mcp = sub.add_parser("mcp", help="Start the zero-dependency JSON-RPC 2.0 Stdio MCP server")
    sp_mcp.add_argument("--allow-loopback", action="store_true")
    sp_mcp.add_argument("--no-private", "--disallow-private", dest="no_private", action="store_true")
    sp_mcp.add_argument("--insecure-tls", action="store_true")
    sp_mcp.add_argument("--work-dir", "--workspace-root", dest="work_dir", default=None)
    sp_mcp.add_argument("--timeout", type=float, default=15.0)
    sp_mcp.add_argument("--allow-writes", action="store_true", help="Enable mutating web_apply_write tool")
    sp_mcp.add_argument("--strict-go-binding", action="store_true", help="Require target/plan_sha256 in GO tokens")
    sp_mcp.add_argument("--require-env-go", action="store_true", help="Require HMAC or host-env verified GO tokens")
    sp_mcp.set_defaults(func=_cmd_mcp)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        return _cmd_doctor(args)
    scrubber = SecretScrubber()
    try:
        return int(args.func(args))
    except ChallengeBlockedError as exc:
        print(f"CHALLENGE_BLOCKED: {scrubber.scrub_text(str(exc))}", file=sys.stderr)
        return EXIT_CHALLENGE_BLOCKED
    except AuthRejectedError as exc:
        print(f"AUTH_MARK: {scrubber.scrub_text(str(exc))}", file=sys.stderr)
        return EXIT_AUTH_FAIL
    except (
        GoRequiredError,
        LockoutBlockedError,
        WriteGuardError,
        PreimageDriftError,
        BrowserPolicyBlockedError,
        SecurityPolicyError,
        RecipeValidationError,
    ) as exc:
        print(f"POLICY_REFUSED: {scrubber.scrub_text(str(exc))}", file=sys.stderr)
        return EXIT_POLICY_REFUSED
    except (TransportError, WriteApplyError, ParseLimitError, ExtractionSchemaError, Exception) as exc:
        print(f"ERROR: {scrubber.scrub_text(str(exc))}", file=sys.stderr)
        return EXIT_TRANSPORT


if __name__ == "__main__":
    raise SystemExit(main())
