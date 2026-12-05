"""Project discovery and scan orchestration."""

from __future__ import annotations

import ast
from pathlib import Path

from . import scoring
from .coverage import executable_lines, run_coverage
from .models import FileReport, ScanResult, TestFileReport
from .rules import scan_source

SKIP_DIRS = {"__pycache__", ".git", ".venv", "venv", "build", "dist", ".tox", "node_modules", ".eggs"}


class ScanError(Exception):
    """Usage/file problem that maps to exit code 2."""


def is_test_file(path: Path) -> bool:
    name = path.name
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py"):
        return True
    return "tests" in path.parts and name.endswith(".py") and name != "__init__.py"


def _discover(root: Path) -> tuple[list[Path], list[Path]]:
    sources: list[Path] = []
    tests: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS or part.startswith(".") for part in rel_parts):
            continue
        if is_test_file(path):
            tests.append(path)
        else:
            sources.append(path)
    return sources, tests


def _code_lines(source: str) -> int:
    return sum(1 for line in source.splitlines() if line.strip())


def _project_modules(root: Path, sources: list[Path]) -> set[str]:
    modules: set[str] = set()
    for path in sources:
        modules.add(path.stem)
        rel = path.relative_to(root)
        if len(rel.parts) > 1:
            modules.add(rel.parts[0])
    return modules


def _analyze_test_file(path: Path, root: Path, project_modules: set[str]) -> TestFileReport:
    rel = str(path.relative_to(root))
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        return TestFileReport(path=rel, test_methods=0, assertions=0, imports_project=False)

    methods = 0
    assertions = 0
    imports_project = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            methods += 1
        elif isinstance(node, ast.Assert):
            assertions += 1
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr.startswith("assert"):
                assertions += 1
            elif isinstance(func, ast.Name) and func.id.startswith("assert"):
                assertions += 1
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in project_modules:
                    imports_project = True
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                imports_project = True
            elif node.module and node.module.split(".")[0] in project_modules:
                imports_project = True
    return TestFileReport(
        path=rel,
        test_methods=methods,
        assertions=assertions,
        imports_project=imports_project,
    )


def scan_project(
    target: Path,
    *,
    enabled_rules: set[str] | None = None,
    skip_tests: bool = False,
    timeout: int = 120,
) -> ScanResult:
    """Scan a project directory (or single .py file) and return the result."""
    target = target.expanduser()
    if not target.exists():
        raise ScanError(f"path does not exist: {target}")

    single_file: Path | None = None
    if target.is_file():
        if target.suffix != ".py":
            raise ScanError(f"not a Python file: {target}")
        root = target.resolve().parent
        single_file = target.resolve()
        sources = [single_file]
        _, tests = _discover(root)
    else:
        root = target.resolve()
        sources, tests = _discover(root)

    if not sources:
        raise ScanError(f"no Python source files found under: {target}")

    result = ScanResult(root=str(root))
    project_modules = _project_modules(root, sources)

    # --- security scan -----------------------------------------------------
    source_texts: dict[Path, str] = {}
    for path in sources:
        text = path.read_text(encoding="utf-8", errors="replace")
        source_texts[path] = text
        findings, error = scan_source(
            text, str(path.relative_to(root)), is_test=False, enabled=enabled_rules
        )
        result.findings.extend(findings)
        if error:
            result.notes.append(error)

    # --- coverage ------------------------------------------------------------
    executed: dict[str, list[int]] = {}
    if skip_tests:
        result.notes.append("test execution skipped (--skip-tests); coverage counted as 0")
    elif not tests:
        result.notes.append("no test files found — coverage is 0 for every file; add tests to raise the score")
    else:
        coverage = run_coverage(root, timeout=timeout)
        executed = coverage.get("executed", {})
        result.tests_run = int(coverage.get("tests_run", 0))
        result.tests_failed = int(coverage.get("failed", 0))
        result.tests_errors = int(coverage.get("errors", 0))
        result.tests_passed = int(coverage.get("passed", 0))
        if coverage.get("error"):
            result.notes.append(f"test run problem: {coverage['error']}")
        if result.tests_failed or result.tests_errors:
            result.notes.append(
                f"{result.tests_failed} test(s) failed and {result.tests_errors} errored — "
                "coverage only counts lines the run actually reached"
            )

    total_executable = 0
    total_covered = 0
    for path in sources:
        rel = str(path.relative_to(root))
        executable = executable_lines(source_texts[path], str(path))
        covered = executable & set(executed.get(rel, []))
        pct = (len(covered) / len(executable) * 100.0) if executable else 100.0
        report = FileReport(
            path=rel,
            executable_lines=len(executable),
            covered_lines=len(covered),
            coverage_pct=pct,
        )
        report.findings = sum(1 for f in result.findings if f.path == rel)
        report.score = scoring.file_score(report, result.findings)
        result.files.append(report)
        total_executable += len(executable)
        total_covered += len(covered)

    result.coverage_pct = (total_covered / total_executable * 100.0) if total_executable else 0.0
    result.files.sort(key=lambda f: (f.score, f.coverage_pct, f.path))

    # --- test quality ---------------------------------------------------------
    test_code_lines = 0
    for path in tests:
        test_code_lines += _code_lines(path.read_text(encoding="utf-8", errors="replace"))
        result.test_files.append(_analyze_test_file(path, root, project_modules))
    source_code_lines = sum(_code_lines(text) for text in source_texts.values())
    result.test_to_code_ratio = (test_code_lines / source_code_lines) if source_code_lines else 0.0
    for test_report in result.test_files:
        if test_report.hollow:
            result.notes.append(
                f"{test_report.path} imports nothing from the project (hollow test file) — "
                "it cannot catch regressions in your code"
            )

    # --- scores -----------------------------------------------------------------
    result.coverage_score = result.coverage_pct
    result.test_quality_score = scoring.test_quality_score(
        result.test_files, result.test_to_code_ratio
    )
    result.security_score = scoring.security_score(result.findings)
    result.overall_score = scoring.overall_score(
        result.coverage_score, result.test_quality_score, result.security_score
    )
    result.grade = scoring.grade_for(result.overall_score)
    return result
