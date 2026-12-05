"""Scoring math: coverage + test quality + security -> 0–100 and a grade.

Weights: coverage 50%, test quality 25%, security 25%. Security starts at
100 and loses points per finding (critical 25, high 15, medium 7, low 3).
Test quality blends test-to-code ratio, assertions per test and the share
of test files that actually import the project (hollow tests score 0 there).
"""

from __future__ import annotations

from .models import FileReport, Finding, TestFileReport

SEVERITY_PENALTY = {"critical": 25.0, "high": 15.0, "medium": 7.0, "low": 3.0}

COVERAGE_WEIGHT = 0.50
TEST_QUALITY_WEIGHT = 0.25
SECURITY_WEIGHT = 0.25


def grade_for(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def security_score(findings: list[Finding]) -> float:
    penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings)
    return max(0.0, 100.0 - penalty)


def file_score(report: FileReport, findings: list[Finding]) -> float:
    """Per-file score: coverage minus that file's security penalties."""
    penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings if f.path == report.path)
    return max(0.0, min(100.0, report.coverage_pct - penalty))


def test_quality_score(
    test_files: list[TestFileReport],
    test_to_code_ratio: float,
) -> float:
    if not test_files:
        return 0.0
    ratio_score = min(100.0, (test_to_code_ratio / 0.5) * 100.0)
    total_methods = sum(t.test_methods for t in test_files)
    total_assertions = sum(t.assertions for t in test_files)
    if total_methods > 0:
        assertion_score = min(100.0, (total_assertions / total_methods / 3.0) * 100.0)
    else:
        assertion_score = 0.0
    hollow_share = sum(1 for t in test_files if t.hollow) / len(test_files)
    hollow_score = (1.0 - hollow_share) * 100.0
    return 0.4 * ratio_score + 0.4 * assertion_score + 0.2 * hollow_score


def overall_score(coverage: float, test_quality: float, security: float) -> float:
    total = (
        COVERAGE_WEIGHT * coverage
        + TEST_QUALITY_WEIGHT * test_quality
        + SECURITY_WEIGHT * security
    )
    return round(max(0.0, min(100.0, total)), 1)
