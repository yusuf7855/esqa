"""Normalized data model shared by every analyzer, the storage layer, the
report generators and the REST API.

Every external tool (cppcheck, clang-tidy, GCC, semgrep ...) and every
built-in analyzer converts its native output into :class:`Finding` objects so
that the rest of the platform never needs to know which tool produced a
result.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEV_RANK[self]

    @classmethod
    def parse(cls, value: str | "Severity" | None, default: "Severity" = None) -> "Severity":
        if isinstance(value, Severity):
            return value
        if value is None:
            return default or cls.MEDIUM
        v = str(value).strip().lower()
        aliases = {
            "error": cls.HIGH, "err": cls.HIGH, "warning": cls.MEDIUM, "warn": cls.MEDIUM,
            "style": cls.LOW, "note": cls.INFO, "information": cls.INFO, "performance": cls.LOW,
            "portability": cls.LOW, "blocker": cls.CRITICAL, "major": cls.HIGH, "minor": cls.LOW,
        }
        if v in aliases:
            return aliases[v]
        try:
            return cls(v)
        except ValueError:
            return default or cls.MEDIUM


_SEV_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class Category(str, Enum):
    QUALITY = "quality"
    SECURITY = "security"
    ARCHITECTURE = "architecture"
    MEMORY = "memory"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class TriageState(str, Enum):
    """Life cycle of a finding as decided by a human reviewer."""

    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    WONT_FIX = "wont_fix"
    FIXED = "fixed"

    @property
    def is_dismissed(self) -> bool:
        return self in (TriageState.FALSE_POSITIVE, TriageState.ACCEPTED_RISK, TriageState.WONT_FIX)


class Location(BaseModel):
    file: str  # project relative, POSIX separators
    line: int = 0
    column: int = 0
    end_line: int | None = None
    end_column: int | None = None
    note: str | None = None


class Finding(BaseModel):
    """A single issue reported by an analyzer."""

    fingerprint: str = ""
    tool: str
    rule_id: str
    title: str
    message: str
    category: Category
    kind: str  # fine grained classification, e.g. "misra", "buffer-overflow", "dead-code"
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    location: Location
    related: list[Location] = Field(default_factory=list)
    function: str | None = None
    cwe: list[int] = Field(default_factory=list)
    standards: dict[str, list[str]] = Field(default_factory=dict)
    recommendation: str = ""
    snippet: str | None = None
    third_party: bool = False
    # Suppression / triage information (filled in by the pipeline)
    suppressed: bool = False
    suppression_reason: str | None = None
    triage: TriageState = TriageState.OPEN
    triage_comment: str | None = None
    # Baseline comparison state: "new" | "existing" (None when no baseline)
    baseline_state: str | None = None
    # Other tools that reported the same issue (deduplication)
    also_reported_by: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_active(self) -> bool:
        return not self.suppressed and not self.triage.is_dismissed and not self.third_party


class ToolStatus(BaseModel):
    name: str
    available: bool = False
    version: str | None = None
    enabled: bool = True
    ran: bool = False
    duration_s: float = 0.0
    findings: int = 0
    error: str | None = None
    notes: list[str] = Field(default_factory=list)


class GitInfo(BaseModel):
    is_repo: bool = False
    commit: str | None = None
    short_commit: str | None = None
    branch: str | None = None
    author: str | None = None
    date: str | None = None
    message: str | None = None
    dirty: bool = False
    remote: str | None = None


class ScorePart(BaseModel):
    """One component of the overall score, with every number needed to recompute it."""

    key: str  # security / quality / memory / architecture / compliance
    penalty: float | None = None  # sum of finding penalties (None for compliance)
    density: float | None = None  # penalty per KLOC
    scale: float | None = None  # tolerated density of the category
    findings: dict[str, int] = Field(default_factory=dict)  # penalised findings by severity
    factors: list[str] = Field(default_factory=list)  # extra multipliers, e.g. RAM above threshold
    score: float | None = None
    weight: float | None = None  # normalised weight (0-1); None when the part is left out
    contribution: float | None = None  # weight x score


class ScoreDetail(BaseModel):
    """Structured form of the score calculation, shown as a table in the UI."""

    kloc: float = 1.0  # code size used for normalisation (minimum 1 KLOC)
    loc: int | None = None
    parts: list[ScorePart] = Field(default_factory=list)
    weighted: float = 100.0  # weighted mean before the critical-security cap
    cap: float | None = None  # applied cap, when an open critical security finding exists
    critical_security: int = 0


class ScoreBreakdown(BaseModel):
    overall: float = 100.0
    grade: str = "A"
    quality: float = 100.0
    security: float = 100.0
    architecture: float = 100.0
    memory: float = 100.0
    compliance: float | None = 100.0  # None: no standard check could be decided (weight redistributed)
    explanation: list[str] = Field(default_factory=list)
    detail: ScoreDetail | None = None  # None for runs stored before the field existed


class RunSummary(BaseModel):
    """Compact numbers used by dashboards, trend charts and quality gates."""

    score: float = 0.0
    grade: str = "-"
    findings_total: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_category: dict[str, int] = Field(default_factory=dict)
    by_tool: dict[str, int] = Field(default_factory=dict)
    security_vulnerabilities: int = 0
    critical_security: int = 0
    misra_violations: int = 0
    compiler_warnings: int = 0
    dead_code: int = 0
    dead_code_by_kind: dict[str, int] = Field(default_factory=dict)
    duplication_pct: float = 0.0
    avg_complexity: float = 0.0
    max_complexity: int = 0
    functions: int = 0
    files: int = 0
    loc: int = 0
    ram_used: int | None = None
    ram_total: int | None = None
    flash_used: int | None = None
    flash_total: int | None = None
    max_stack_bytes: int | None = None
    compliance_pct: float | None = None
    new_findings: int | None = None
    fixed_findings: int | None = None
    suppressed: int = 0


class RunResult(BaseModel):
    """Complete result of one analysis run."""

    schema_version: str = "1.0"
    run_id: str
    project_id: str
    project_name: str
    project_root: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    duration_s: float = 0.0
    status: str = "running"  # running | completed | failed | cancelled
    error: str | None = None
    git: GitInfo = Field(default_factory=GitInfo)
    baseline_run_id: str | None = None
    tools: list[ToolStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    fixed_findings: list[Finding] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    compliance: dict[str, Any] = Field(default_factory=dict)
    score: ScoreBreakdown = Field(default_factory=ScoreBreakdown)
    summary: RunSummary = Field(default_factory=RunSummary)
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
    log: list[str] = Field(default_factory=list)
    engine_version: str = ""

    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.is_active]
