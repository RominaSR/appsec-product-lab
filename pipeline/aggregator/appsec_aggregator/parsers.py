"""One parser class per tool. Each turns the tool's JSON report into Finding objects."""
from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from pathlib import Path
from urllib.parse import urlparse

from .models import Category, Finding, Severity

CWE_RE = re.compile(r"CWE-\d+")


def first_cwe(value) -> str | None:
    """Semgrep and others give CWE as a string or a list of strings; keep the first ID."""
    if not value:
        return None
    text = " ".join(value) if isinstance(value, list) else str(value)
    match = CWE_RE.search(text)
    return match.group(0) if match else None


def normalise_path(path: str) -> str:
    """Make paths comparable across tools: 'targets/juice-shop/routes/x.ts' and 'routes/x.ts'."""
    path = path.replace("\\", "/")
    for marker in ("juice-shop/", "/usr/src/", "/work/"):
        if marker in path:
            path = path.split(marker, 1)[1]
    return path.lstrip("./")


class Parser(ABC):
    """Common interface: every parser reads one report file and returns findings."""

    tool: str = "base"

    def load(self, path: str | Path) -> dict:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def parse_file(self, path: str | Path) -> list[Finding]:
        return self.parse(self.load(path))

    @abstractmethod
    def parse(self, data: dict) -> list[Finding]:
        """Turn the tool's JSON structure into normalised findings."""


class SemgrepParser(Parser):
    tool = "semgrep"

    def parse(self, data: dict) -> list[Finding]:
        findings = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            findings.append(Finding(
                tool=self.tool,
                rule_id=r.get("check_id", "?"),
                title=extra.get("message", "").strip().splitlines()[0][:200] if extra.get("message") else r.get("check_id", "?"),
                category=Category.CODE,
                severity=Severity.from_label(extra.get("severity")),
                location=normalise_path(r.get("path", "?")),
                line=r.get("start", {}).get("line"),
                cwe=first_cwe(meta.get("cwe")),
            ))
        return findings


class SonarQubeParser(Parser):
    """Reads the JSON of GET /api/issues/search. Keeps security issues by default."""

    tool = "sonarqube"

    def __init__(self, security_only: bool = True):
        self.security_only = security_only

    def parse(self, data: dict) -> list[Finding]:
        findings = []
        for issue in data.get("issues", []):
            impacts = issue.get("impacts", [])
            security = [i for i in impacts if i.get("softwareQuality") == "SECURITY"]
            if self.security_only and not security:
                continue
            chosen = security or impacts
            severity = max((Severity.from_label(i.get("severity")) for i in chosen),
                           key=lambda s: s.rank, default=Severity.from_label(issue.get("severity")))
            component = issue.get("component", "?")
            findings.append(Finding(
                tool=self.tool,
                rule_id=issue.get("rule", "?"),
                title=issue.get("message", "")[:200],
                category=Category.CODE,
                severity=severity,
                location=normalise_path(component.split(":", 1)[-1]),
                line=issue.get("line"),
                cwe=first_cwe(issue.get("tags")),
            ))
        return findings


class ZapParser(Parser):
    """Reads the JSON written by zap-baseline.py / zap-full-scan.py (-J)."""

    tool = "zap"
    RISK = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}

    def __init__(self, in_scope_host: str | None = None):
        self.in_scope_host = in_scope_host   # drop instances outside the target (e.g. github.com)

    def parse(self, data: dict) -> list[Finding]:
        findings = []
        for site in data.get("site", []):
            for alert in site.get("alerts", []):
                severity = self.RISK.get(str(alert.get("riskcode")), Severity.INFO)
                cwe = alert.get("cweid")
                seen = set()
                for inst in alert.get("instances", []) or [{"uri": site.get("@name", "?")}]:
                    uri = inst.get("uri", "?")
                    host = urlparse(uri).hostname
                    if self.in_scope_host and host and host != self.in_scope_host:
                        continue
                    path = urlparse(uri).path or "/"
                    key = (path, inst.get("param"))
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(Finding(
                        tool=self.tool,
                        rule_id=str(alert.get("pluginid", "?")),
                        title=alert.get("alert") or alert.get("name", "?"),
                        category=Category.WEB,
                        severity=severity,
                        location=path,
                        cwe=f"CWE-{cwe}" if cwe not in (None, "", "-1", "0") else None,
                        extra={"param": inst.get("param"), "evidence": inst.get("evidence")},
                    ))
        return findings


class GrypeParser(Parser):
    """Reads `grype ... -o json`. Uses EPSS and KEV data when Grype provides them."""

    tool = "grype"

    def parse(self, data: dict) -> list[Finding]:
        findings = []
        for m in data.get("matches", []):
            vuln = m.get("vulnerability", {})
            art = m.get("artifact", {})
            vid = vuln.get("id", "?")
            related = [r.get("id") for r in m.get("relatedVulnerabilities", []) if r.get("id", "").startswith("CVE-")]
            cve = vid if vid.startswith("CVE-") else (related[0] if related else vid)
            epss = (vuln.get("epss") or [{}])[0]
            fix = vuln.get("fix", {})
            findings.append(Finding(
                tool=self.tool,
                rule_id=vid,
                title=f"{vid} in {art.get('name')} {art.get('version')}",
                category=Category.DEPENDENCY,
                severity=Severity.from_label(vuln.get("severity")),
                location=art.get("purl") or art.get("name", "?"),
                cve=cve,
                cwe=first_cwe([c.get("cwe") for c in vuln.get("cwes", []) if isinstance(c, dict)]) if vuln.get("cwes") else None,
                component=art.get("name"),
                installed_version=art.get("version"),
                fixed_version=", ".join(fix.get("versions", [])) or fix.get("state"),
                epss=epss.get("epss"),
                epss_percentile=epss.get("percentile"),
                kev=bool(vuln.get("knownExploited")),
                extra={"type": art.get("type"), "fix_state": fix.get("state")},
            ))
        return findings


PARSERS: dict[str, type[Parser]] = {
    "semgrep": SemgrepParser,
    "sonarqube": SonarQubeParser,
    "zap": ZapParser,
    "grype": GrypeParser,
}
