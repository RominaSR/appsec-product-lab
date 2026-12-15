"""Turn severity, EPSS, KEV and human triage into a priority (P1..P4) and an SLA."""
from __future__ import annotations

import json
from pathlib import Path

from .models import Category, Finding, Severity


class Prioritizer:
    """Policy: KEV or confirmed exploitation first, then likelihood (EPSS), then severity."""

    SLA_DAYS = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}

    def __init__(self, epss_threshold: float = 0.10, percentile_threshold: float = 0.90,
                 confirmed: set[tuple[str, int | None]] | None = None):
        self.epss_threshold = epss_threshold
        self.percentile_threshold = percentile_threshold
        self.confirmed = confirmed or set()

    @classmethod
    def with_triage_file(cls, path: str | Path | None, **kwargs) -> "Prioritizer":
        """triage.json lists locations a human has confirmed by exploitation."""
        confirmed = set()
        if path:
            for item in json.loads(Path(path).read_text(encoding="utf-8")).get("confirmed", []):
                confirmed.add((item["location"], item.get("line")))
        return cls(confirmed=confirmed, **kwargs)

    def is_confirmed(self, f: Finding) -> bool:
        return (f.location, f.line) in self.confirmed or (f.location, None) in self.confirmed

    def likely_exploited(self, f: Finding) -> bool:
        return ((f.epss or 0) >= self.epss_threshold
                or (f.epss_percentile or 0) >= self.percentile_threshold)

    def priority(self, f: Finding) -> str:
        high = f.severity.rank >= Severity.HIGH.rank
        if f.kev or f.confirmed:
            return "P1"
        if f.category is Category.DEPENDENCY:
            if high and self.likely_exploited(f):
                return "P1"
            if high:
                return "P2"
            return "P3" if f.severity is Severity.MEDIUM else "P4"
        if f.severity is Severity.CRITICAL:
            return "P1"
        if f.severity is Severity.HIGH:
            return "P2"
        return "P3" if f.severity is Severity.MEDIUM else "P4"

    def apply(self, findings: list[Finding]) -> list[Finding]:
        for f in findings:
            f.confirmed = f.confirmed or self.is_confirmed(f)
            f.priority = self.priority(f)
            f.sla_days = self.SLA_DAYS[f.priority]
        return findings
