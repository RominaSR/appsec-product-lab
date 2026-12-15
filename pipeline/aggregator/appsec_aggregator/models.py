"""Domain model: one normalised Finding, whatever tool produced it."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    """Common severity scale. Each tool has its own words; parsers map them here."""

    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1

    @property
    def rank(self) -> int:
        return self.value

    @classmethod
    def from_label(cls, label: str | None) -> "Severity":
        """Map any tool's label (ERROR, Blocker, riskcode 3, Negligible...) to the common scale."""
        mapping = {
            "critical": cls.CRITICAL, "blocker": cls.CRITICAL,
            "high": cls.HIGH, "error": cls.HIGH, "major": cls.HIGH,
            "medium": cls.MEDIUM, "warning": cls.MEDIUM, "moderate": cls.MEDIUM,
            "low": cls.LOW, "minor": cls.LOW,
            "info": cls.INFO, "informational": cls.INFO, "negligible": cls.INFO, "unknown": cls.INFO,
        }
        return mapping.get((label or "unknown").strip().lower(), cls.INFO)


class Category(Enum):
    CODE = "code"              # SAST: a line of source code
    WEB = "web"                # DAST: a URL of the running application
    DEPENDENCY = "dependency"  # SCA: a third-party component and version


@dataclass
class Finding:
    """One security finding, normalised across tools."""

    tool: str
    rule_id: str
    title: str
    category: Category
    severity: Severity
    location: str                      # file path, URL or package name
    line: int | None = None
    cwe: str | None = None             # "CWE-89"
    cve: str | None = None             # "CVE-2015-9235" or advisory ID
    component: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    epss: float | None = None          # probability 0..1
    epss_percentile: float | None = None
    kev: bool = False
    confirmed: bool = False            # exploited by a human during triage
    priority: str | None = None        # P1..P4, set by the Prioritizer
    sla_days: int | None = None
    extra: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable identity used to deduplicate the same finding across repeated scans."""
        key = "|".join(str(x) for x in (
            self.tool, self.rule_id, self.location, self.line,
            self.component, self.installed_version, self.cve))
        return hashlib.sha256(key.encode()).hexdigest()[:32]
