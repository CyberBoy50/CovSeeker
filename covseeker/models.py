"""Data models for CovSeeker scan results."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITIES = tuple(SEVERITY_ORDER)


@dataclass
class Finding:
    """One security-rule hit in one file."""

    rule_id: str
    name: str
    severity: str
    path: str
    line: int
    evidence: str
    line_text: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "evidence": self.evidence,
            "line_text": self.line_text,
        }


@dataclass
class FileReport:
    """Per-source-file coverage + security summary."""

    path: str
    executable_lines: int
    covered_lines: int
    coverage_pct: float
    findings: int = 0
    score: float = 0.0

    @property
    def missed_lines(self) -> int:
        return max(0, self.executable_lines - self.covered_lines)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "executable_lines": self.executable_lines,
            "covered_lines": self.covered_lines,
            "missed_lines": self.missed_lines,
            "coverage_pct": round(self.coverage_pct, 1),
            "findings": self.findings,
            "score": round(self.score, 1),
        }


@dataclass
class TestFileReport:
    """Per-test-file quality signals."""

    path: str
    test_methods: int
    assertions: int
    imports_project: bool

    @property
    def hollow(self) -> bool:
        return not self.imports_project

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "test_methods": self.test_methods,
            "assertions": self.assertions,
            "imports_project": self.imports_project,
            "hollow": self.hollow,
        }


@dataclass
class ScanResult:
    """Everything one scan produced."""

    root: str
    files: list[FileReport] = field(default_factory=list)
    test_files: list[TestFileReport] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tests_run: int = 0
    tests_passed: int = 0
    tests_failed: int = 0
    tests_errors: int = 0
    coverage_pct: float = 0.0
    coverage_score: float = 0.0
    test_quality_score: float = 0.0
    security_score: float = 100.0
    overall_score: float = 0.0
    grade: str = "F"
    test_to_code_ratio: float = 0.0

    @property
    def has_tests(self) -> bool:
        return bool(self.test_files)

    def findings_at_or_above(self, severity: str) -> list[Finding]:
        threshold = SEVERITY_ORDER[severity]
        return [f for f in self.findings if SEVERITY_ORDER[f.severity] >= threshold]

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "overall_score": round(self.overall_score, 1),
            "grade": self.grade,
            "coverage_pct": round(self.coverage_pct, 1),
            "scores": {
                "coverage": round(self.coverage_score, 1),
                "test_quality": round(self.test_quality_score, 1),
                "security": round(self.security_score, 1),
            },
            "tests": {
                "files": len(self.test_files),
                "run": self.tests_run,
                "passed": self.tests_passed,
                "failed": self.tests_failed,
                "errors": self.tests_errors,
                "test_to_code_ratio": round(self.test_to_code_ratio, 3),
            },
            "files": [f.to_dict() for f in self.files],
            "test_files": [t.to_dict() for t in self.test_files],
            "findings": [f.to_dict() for f in self.findings],
            "notes": self.notes,
        }
