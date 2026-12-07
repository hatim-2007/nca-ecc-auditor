"""Data models for NCA-ECC-Auditor compliance reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class ControlStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    NOT_APPLICABLE = "N/A"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class ControlResult:
    control_id: str
    nca_reference: str
    domain: str
    title: str
    section: str
    status: ControlStatus
    severity: Severity
    observed: str
    expected: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["severity"] = self.severity.value
        return data


@dataclass
class ComplianceReport:
    target: str
    system_name: str = "Audited System"
    results: list[ControlResult] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    def status_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in ControlStatus}
        for res in self.results:
            counts[res.status.value] += 1
        return counts

    @property
    def applicable_count(self) -> int:
        return sum(1 for r in self.results if r.status != ControlStatus.NOT_APPLICABLE)

    @property
    def compliance_percentage(self) -> float:
        applicable = self.applicable_count
        if applicable == 0:
            return 0.0
        score = 0.0
        for r in self.results:
            if r.status == ControlStatus.PASS:
                score += 1.0
            elif r.status == ControlStatus.PARTIAL:
                score += 0.5
        return round((score / applicable) * 100.0, 1)

    @property
    def compliance_grade(self) -> str:
        pct = self.compliance_percentage
        if pct >= 90.0:
            return "COMPLIANT"
        if pct >= 70.0:
            return "PARTIALLY COMPLIANT"
        return "NON-COMPLIANT"

    def domain_summary(self) -> list[dict[str, Any]]:
        grouped: dict[str, list[ControlResult]] = {}
        for r in self.results:
            grouped.setdefault(r.domain, []).append(r)

        summary: list[dict[str, Any]] = []
        for domain, items in sorted(grouped.items()):
            applicable = [i for i in items if i.status != ControlStatus.NOT_APPLICABLE]
            passed = sum(1 for i in applicable if i.status == ControlStatus.PASS)
            partial = sum(1 for i in applicable if i.status == ControlStatus.PARTIAL)
            failed = sum(1 for i in applicable if i.status == ControlStatus.FAIL)
            pct = (
                round(((passed + 0.5 * partial) / len(applicable)) * 100.0, 1)
                if applicable
                else 0.0
            )
            summary.append(
                {
                    "domain": domain,
                    "total": len(applicable),
                    "passed": passed,
                    "partial": partial,
                    "failed": failed,
                    "compliance_percentage": pct,
                }
            )
        return summary

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "NCA-ECC-Auditor",
            "version": "1.0.0",
            "framework": "Saudi NCA Essential Cybersecurity Controls (ECC)",
            "target": self.target,
            "system_name": self.system_name,
            "generated_at": self.generated_at,
            "compliance_percentage": self.compliance_percentage,
            "compliance_grade": self.compliance_grade,
            "applicable_controls": self.applicable_count,
            "status_counts": self.status_counts(),
            "domain_summary": self.domain_summary(),
            "results": [r.to_dict() for r in self.results],
        }
