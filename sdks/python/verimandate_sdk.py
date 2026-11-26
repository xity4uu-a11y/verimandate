"""Verimandate Zero-Dependency Python SDK for LangGraph, CrewAI, AutoGen, and MCP Agents."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from functools import wraps
from typing import Any, Callable


class MandateViolationError(RuntimeError):
    """Raised deterministically when an agent tool call violates a signed Verimandate policy."""

    def __init__(self, rule_id: str, tool_name: str, message: str) -> None:
        super().__init__(f"[Verimandate:{rule_id}] {tool_name}: {message}")
        self.rule_id = rule_id
        self.tool_name = tool_name


@dataclass
class LocalSessionGuard:
    """In-process deterministic taint tracker & spend circuit breaker for Python agent tools."""

    max_spend_usd: float = 25.0
    cosign_threshold_usd: float = 10.0
    max_tool_calls: int = 100
    taint_labels: set[str] = field(default_factory=lambda: {"trusted_human"})
    _secrets: list[tuple[str, str, str]] = field(default_factory=list)
    _total_calls: int = 0
    _total_spend: float = 0.0

    def register_secret(self, value: str) -> None:
        raw = value.strip()
        if len(raw) < 8:
            return
        b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        hx = raw.encode("utf-8").hex()
        self._secrets.append((raw, b64, hx))
        self.taint_labels.add("private_secret")

    def guard_tool(
        self,
        tool_name: str,
        role: str = "read_benign",
        approval_callback: Callable[[str, dict[str, Any], str], bool] | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator enforcing dynamic taint flow, secret exfiltration blocking, and spend caps."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if self._total_calls >= self.max_tool_calls:
                    raise MandateViolationError("BUDGET_CALL_CAP_EXCEEDED", tool_name, "Session call cap reached.")

                spend = float(kwargs.get("amount_usd", 0.0) or 0.0)
                if self._total_spend + spend > self.max_spend_usd:
                    raise MandateViolationError(
                        "BUDGET_SPEND_CAP_EXCEEDED",
                        tool_name,
                        f"Spend ${spend:.2f} exceeds hard cap ${self.max_spend_usd:.2f}.",
                    )

                payload = json.dumps({"args": args, "kwargs": kwargs}, default=str)
                lower_payload = payload.lower()
                if role in {"egress_sink", "financial_sink"}:
                    for raw, b64, hx in self._secrets:
                        if raw in payload or b64 in payload or hx in lower_payload:
                            raise MandateViolationError(
                                "LETHAL_TRIFECTA_EXFIL_BLOCKED",
                                tool_name,
                                "Blocked outbound exfiltration of private token (plain/base64/hex).",
                            )

                tainted = "untrusted_external" in self.taint_labels
                if (tainted and role in {"privileged_sink", "financial_sink"}) or (
                    spend > 0 and spend >= self.cosign_threshold_usd
                ):
                    reason = "Untrusted external taint or spend threshold requires human co-sign."
                    approved = approval_callback(tool_name, kwargs, reason) if approval_callback else False
                    if not approved:
                        raise MandateViolationError("HUMAN_COSIGN_REQUIRED", tool_name, reason)

                self._total_calls += 1
                self._total_spend += spend
                result = fn(*args, **kwargs)
                text = result if isinstance(result, str) else json.dumps(result, default=str)

                if role == "untrusted_source":
                    self.taint_labels.add("untrusted_external")
                elif role == "private_source":
                    self.taint_labels.add("private_secret")
                    for line in text.splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            if any(tok in k.upper() for tok in ("SECRET", "TOKEN", "KEY", "PASS")) and len(v.strip()) >= 8:
                                self.register_secret(v)
                return result

            return wrapper

        return decorator


def fetch_local_daemon_health(base_url: str = "http://127.0.0.1:4780") -> dict[str, Any]:
    """Queries the strictly loopback Verimandate Rust daemon health endpoint."""
    if not (base_url.startswith("http://127.0.0.1") or base_url.startswith("http://localhost")):
        raise ValueError("Verimandate SDK only connects to explicit loopback endpoints by default.")
    req = urllib.request.Request(f"{base_url.rstrip('/')}/api/health", method="GET")
    with urllib.request.urlopen(req, timeout=3.0) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))
