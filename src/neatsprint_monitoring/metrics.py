"""Prometheus counters for capture gaps and deletion intents (IMP-AGT-02)."""

from __future__ import annotations

from prometheus_client import Counter

CAPTURE_GAPS = Counter(
    "neatsprint_capture_gaps_total",
    "Expected capture slots recorded as missing after lease reconciliation.",
    ["reason"],
)
CAPTURE_DELETIONS = Counter(
    "neatsprint_capture_deletions_total",
    "Capture deletion intents/tombstones accepted, by request source.",
    ["source"],
)
