"""Text and JSON report rendering."""

from __future__ import annotations

import json

from .models import ScanResult
from .rules import RULES


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def render_rules() -> str:
    lines = [f"CovSeeker rules ({len(RULES)}):", ""]
    for rule_id in sorted(RULES):
        meta = RULES[rule_id]
        lines.append(f"  {rule_id}  [{meta['severity']:<8}]  {meta['name']}")
        lines.append(f"           {meta['detects']}")
    return "\n".join(lines)


def render_text(result: ScanResult) -> str:
    out: list[str] = []
    out.append("=" * 72)
    out.append("CovSeeker — code quality report")
    out.append("=" * 72)
    out.append(f"Project: {result.root}")
    out.append("")
    out.append(f"Overall score: {result.overall_score:.1f} / 100   Grade: {result.grade}")
    out.append(f"  Coverage:     {result.coverage_score:6.1f}  (line coverage {result.coverage_pct:.1f}%)")
    out.append(f"  Test quality: {result.test_quality_score:6.1f}")
    out.append(f"  Security:     {result.security_score:6.1f}  ({len(result.findings)} finding(s))")
    out.append("")
    out.append(
        f"Tests: {result.tests_run} run, {result.tests_passed} passed, "
        f"{result.tests_failed} failed, {result.tests_errors} errors "
        f"({len(result.test_files)} test file(s), test-to-code ratio {result.test_to_code_ratio:.2f})"
    )
    out.append("")
    out.append("-" * 72)
    out.append("Files (worst first)")
    out.append("-" * 72)
    out.append(f"{'score':>6}  {'cover':>6}  {'lines':>12}  file")
    for report in result.files:
        lines = f"{report.covered_lines}/{report.executable_lines}"
        out.append(
            f"{report.score:6.1f}  {report.coverage_pct:5.1f}%  {lines:>12}  {report.path}"
        )
    out.append("")

    if result.test_files:
        out.append("-" * 72)
        out.append("Test files")
        out.append("-" * 72)
        for test in result.test_files:
            hollow = "  HOLLOW (imports nothing from the project)" if test.hollow else ""
            out.append(
                f"  {test.path}: {test.test_methods} test(s), {test.assertions} assertion(s){hollow}"
            )
        out.append("")

    if result.findings:
        out.append("-" * 72)
        out.append("Security findings")
        out.append("-" * 72)
        for finding in result.findings:
            out.append(
                f"  [{finding.rule_id}] {finding.name} — severity: {finding.severity}"
            )
            out.append(f"    Location: {finding.path}:{finding.line}")
            out.append(f"    Evidence: {finding.evidence}")
            if finding.line_text:
                out.append(f"    Line: {finding.line_text}")
        out.append("")

    worst = result.files[:3]
    if worst:
        out.append("-" * 72)
        out.append("Where to improve first")
        out.append("-" * 72)
        for report in worst:
            if report.coverage_pct < 100:
                out.append(
                    f"  {report.path}: {report.missed_lines} executable line(s) never run by tests"
                )
        for finding in result.findings:
            if finding.severity in ("critical", "high"):
                out.append(f"  Fix [{finding.rule_id}] at {finding.path}:{finding.line} — {finding.name}")
        out.append("")

    if result.notes:
        out.append("-" * 72)
        out.append("Notes")
        out.append("-" * 72)
        for note in result.notes:
            out.append(f"  - {note}")
        out.append("")

    out.append("Only scan code you own or have permission to review.")
    return "\n".join(out)
