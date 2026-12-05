"""Test runner executed in a subprocess: runs unittest tests under sys.settrace.

Usage: python3 -m covseeker.runner <project_root> <output_json>

Writes JSON: {"executed": {relpath: [line, ...]}, "tests_run": n,
"passed": n, "failed": n, "errors": n, "skipped": n, "error": str|null}

Running in a subprocess keeps the scanned project's imports and test side
effects out of the CovSeeker process itself.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

SKIP_DIRS = {"__pycache__", ".git", ".venv", "venv", "build", "dist", ".tox", "node_modules"}


def _is_test_file(path: Path) -> bool:
    name = path.name
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py"):
        return True
    return "tests" in path.parts and name.endswith(".py") and name != "__init__.py"


def _find_test_files(root: Path) -> list[Path]:
    found = []
    for path in sorted(root.rglob("*.py")):
        if any(part in SKIP_DIRS or part.startswith(".") for part in path.relative_to(root).parts):
            continue
        if _is_test_file(path):
            found.append(path)
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python3 -m covseeker.runner <root> <output_json>", file=sys.stderr)
        return 2
    root = Path(argv[1]).resolve()
    output = Path(argv[2])

    result: dict = {
        "executed": {},
        "tests_run": 0,
        "passed": 0,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
        "error": None,
    }

    for candidate in (root, root / "src"):
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))

    executed: dict[str, set[int]] = {}
    root_str = str(root)

    def local_tracer(frame, event, arg):
        if event == "line":
            filename = frame.f_code.co_filename
            if filename.startswith(root_str):
                rel = str(Path(filename).relative_to(root))
                executed.setdefault(rel, set()).add(frame.f_lineno)
        return local_tracer

    def global_tracer(frame, event, arg):
        filename = frame.f_code.co_filename
        if filename.startswith(root_str):
            return local_tracer
        return None

    test_files = _find_test_files(root)
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    load_errors: list[str] = []

    # Trace from before test modules load, so import-time lines in the
    # project modules (def statements, module constants) count as covered.
    sys.settrace(global_tracer)
    for index, test_file in enumerate(test_files):
        module_name = f"_covseeker_test_{index}_{test_file.stem}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, test_file)
            if spec is None or spec.loader is None:
                load_errors.append(f"{test_file}: could not create import spec")
                continue
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
            suite.addTests(loader.loadTestsFromModule(module))
        except Exception as exc:  # noqa: BLE001 - report, don't crash the scan
            load_errors.append(f"{test_file.name}: {type(exc).__name__}: {exc}")

    if load_errors:
        result["error"] = "; ".join(load_errors)

    runner = unittest.TextTestRunner(verbosity=0, stream=io.StringIO())
    try:
        outcome = runner.run(suite)
    finally:
        sys.settrace(None)

    result["tests_run"] = outcome.testsRun
    result["failed"] = len(outcome.failures)
    result["errors"] = len(outcome.errors)
    result["skipped"] = len(outcome.skipped)
    result["passed"] = outcome.testsRun - len(outcome.failures) - len(outcome.errors) - len(outcome.skipped)
    result["executed"] = {rel: sorted(lines) for rel, lines in executed.items()}

    output.write_text(json.dumps(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
