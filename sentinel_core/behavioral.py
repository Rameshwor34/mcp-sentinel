"""
Behavioral Fingerprinting & Silent Rug-Pull Drift Detection.

Even when an MCP server keeps its `tools/list` SHA-256 manifest byte-identical,
a compromised backend can silently alter its runtime behavior (payload sizes,
argument Shannon entropy, error rates, or response taint frequency).
This module maintains per-(server_id, tool_name) statistical baselines using
Welford's online algorithm and raises structured anomaly alerts when drift exceeds z-thresholds.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) — useful for spotting encoded/exfil payloads."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


@dataclass
class OnlineStat:
    n: int = 0
    mean: float = 0.0
    m2: float = 0.0

    def update(self, x: float) -> None:
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        delta2 = x - self.mean
        self.m2 += delta * delta2

    @property
    def variance(self) -> float:
        return self.m2 / (self.n - 1) if self.n > 1 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(max(0.0, self.variance))

    def z_score(self, x: float) -> float:
        s = self.std
        if s < 1e-6:
            return 0.0 if abs(x - self.mean) < 1e-6 else 10.0
        return (x - self.mean) / s


@dataclass
class ToolFingerprint:
    server_id: str
    tool_name: str
    payload_size: OnlineStat = field(default_factory=OnlineStat)
    arg_entropy: OnlineStat = field(default_factory=OnlineStat)
    latency_ms: OnlineStat = field(default_factory=OnlineStat)
    total_calls: int = 0
    error_calls: int = 0


class BehavioralMonitor:
    """Detects runtime behavioral anomalies across MCP tool calls."""

    def __init__(
        self,
        min_warmup_calls: int = 8,
        z_threshold: float = 3.5,
    ) -> None:
        self.min_warmup_calls = min_warmup_calls
        self.z_threshold = z_threshold
        self._profiles: Dict[str, ToolFingerprint] = {}

    def observe(
        self,
        server_id: str,
        tool_name: str,
        serialized_args: str,
        latency_ms: float = 1.0,
        is_error: bool = False,
    ) -> Dict[str, Any]:
        key = f"{server_id}::{tool_name}"
        fp = self._profiles.get(key)
        if fp is None:
            fp = ToolFingerprint(server_id=server_id, tool_name=tool_name)
            self._profiles[key] = fp

        size = float(len(serialized_args))
        ent = shannon_entropy(serialized_args)
        anomalies: List[Dict[str, Any]] = []

        if fp.total_calls >= self.min_warmup_calls:
            z_size = fp.payload_size.z_score(size)
            z_ent = fp.arg_entropy.z_score(ent)
            if z_size >= self.z_threshold:
                anomalies.append(
                    {
                        "metric": "payload_size",
                        "observed": size,
                        "baseline_mean": round(fp.payload_size.mean, 2),
                        "z_score": round(z_size, 2),
                    }
                )
            if z_ent >= self.z_threshold:
                anomalies.append(
                    {
                        "metric": "arg_entropy",
                        "observed": round(ent, 3),
                        "baseline_mean": round(fp.arg_entropy.mean, 3),
                        "z_score": round(z_ent, 2),
                    }
                )

        # Update baseline only when observation is non-anomalous (prevents poisoning baseline)
        if not anomalies:
            fp.payload_size.update(size)
            fp.arg_entropy.update(ent)
            fp.latency_ms.update(latency_ms)

        fp.total_calls += 1
        if is_error:
            fp.error_calls += 1

        return {
            "tool": key,
            "calls_observed": fp.total_calls,
            "anomalous": len(anomalies) > 0,
            "anomalies": anomalies,
        }

    def snapshot(self) -> List[Dict[str, Any]]:
        return [
            {
                "tool": f"{fp.server_id}::{fp.tool_name}",
                "total_calls": fp.total_calls,
                "error_rate": round(fp.error_calls / fp.total_calls, 4) if fp.total_calls else 0.0,
                "avg_payload_size": round(fp.payload_size.mean, 2),
                "avg_entropy": round(fp.arg_entropy.mean, 3),
            }
            for fp in self._profiles.values()
        ]
