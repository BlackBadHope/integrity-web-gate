"""Structured JSONL telemetry logger for the Universal Web Driver.

100% Python 3.11+ stdlib only. Every recorded hop and warning passes through
`SecretScrubber` before being stored in memory or appended to disk.
"""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .security import SecretScrubber


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class TelemetryLogger:
    """Structured JSONL hop recorder with mandatory SecretScrubber sanitization."""

    def __init__(
        self,
        *,
        scrubber: SecretScrubber | None = None,
        jsonl_path: Path | str | None = None,
        trace_id: str | None = None,
        default_tier: str = "http",
        default_profile: str = "generic",
    ) -> None:
        self.scrubber = scrubber if scrubber is not None else SecretScrubber()
        self.jsonl_path = Path(jsonl_path) if jsonl_path is not None else None
        self.trace_id = trace_id or uuid.uuid4().hex[:16]
        self.default_tier = default_tier
        self.default_profile = default_profile
        self._lock = threading.RLock()
        self._events: list[dict[str, Any]] = []

    @property
    def events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)

    def _emit(self, raw_entry: dict[str, Any]) -> dict[str, Any]:
        clean = self.scrubber.scrub_obj(raw_entry)
        line = json.dumps(clean, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self._events.append(clean)
            if self.jsonl_path is not None:
                self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self.jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
        return clean

    def log_hop(
        self,
        *,
        method: str,
        url: str,
        status: int | None,
        latency_ms: float,
        bytes_in: int = 0,
        bytes_out: int = 0,
        tier: str | None = None,
        profile: str | None = None,
        escalated: bool = False,
        sent: bool = True,
        device_writes: int = 0,
        error_code: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a single network/browser hop with full SecretScrubber sanitization."""
        entry: dict[str, Any] = {
            "trace_id": self.trace_id,
            "ts_utc": _utc_now_iso(),
            "tier": tier or self.default_tier,
            "profile": profile or self.default_profile,
            "method": str(method).upper(),
            "url": str(url),
            "status": status,
            "latency_ms": round(float(latency_ms), 3),
            "bytes_in": int(bytes_in),
            "bytes_out": int(bytes_out),
            "escalated": bool(escalated),
            "sent": bool(sent),
            "device_writes": int(device_writes),
            "error_code": error_code,
        }
        if extra:
            entry["extra"] = extra
        return self._emit(entry)

    # Alias for callers preferring .record(...)
    record = log_hop

    def log_warning(
        self,
        code: str,
        message: str,
        *,
        tier: str | None = None,
        profile: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a structured security/transport warning event (e.g. insecure_tls=True)."""
        entry: dict[str, Any] = {
            "trace_id": self.trace_id,
            "ts_utc": _utc_now_iso(),
            "tier": tier or self.default_tier,
            "profile": profile or self.default_profile,
            "method": "WARN",
            "url": "",
            "status": None,
            "latency_ms": 0.0,
            "bytes_in": 0,
            "bytes_out": 0,
            "escalated": False,
            "sent": False,
            "device_writes": 0,
            "error_code": str(code),
            "warning": str(message),
        }
        if extra:
            entry["extra"] = extra
        return self._emit(entry)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            hops = [e for e in self._events if e.get("method") != "WARN"]
            warnings = [e for e in self._events if e.get("method") == "WARN"]
            return {
                "trace_id": self.trace_id,
                "total_hops": len(hops),
                "total_warnings": len(warnings),
                "bytes_in": sum(int(e.get("bytes_in", 0)) for e in hops),
                "bytes_out": sum(int(e.get("bytes_out", 0)) for e in hops),
                "device_writes": sum(int(e.get("device_writes", 0)) for e in hops),
                "escalations": sum(1 for e in hops if e.get("escalated")),
                "errors": sum(1 for e in hops if e.get("error_code")),
            }

    def to_jsonl(self) -> str:
        with self._lock:
            return "\n".join(
                json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in self._events
            )
