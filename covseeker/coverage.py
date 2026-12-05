"""Line-coverage computation: executable lines + traced execution."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import types
from pathlib import Path


def executable_lines(source: str, filename: str = "<covseeker>") -> set[int]:
    """Line numbers that bytecode can execute, from the code object's line table."""
    try:
        code = compile(source, filename, "exec")
    except SyntaxError:
        return set()
    lines: set[int] = set()
    stack = [code]
    while stack:
        current = stack.pop()
        for start, _end, line in current.co_lines():
            if line is not None and line >= 1:
                lines.add(line)
        for const in current.co_consts:
            if isinstance(const, types.CodeType):
                stack.append(const)
    return lines


def run_coverage(root: Path, timeout: int = 120) -> dict:
    """Run the project's tests in a subprocess and return the runner's JSON.

    On any subprocess problem, returns a dict with an "error" message and
    empty execution data — the scan reports it plainly instead of crashing.
    """
    with tempfile.TemporaryDirectory(prefix="covseeker-") as tmp:
        output = Path(tmp) / "coverage.json"
        command = [sys.executable, "-m", "covseeker.runner", str(root), str(output)]
        env = dict(os.environ)
        package_parent = str(Path(__file__).resolve().parent.parent)
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = package_parent + (os.pathsep + existing if existing else "")
        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=str(root),
                env=env,
            )
        except subprocess.TimeoutExpired:
            return {"executed": {}, "tests_run": 0, "passed": 0, "failed": 0,
                    "errors": 0, "skipped": 0,
                    "error": f"test run timed out after {timeout}s; coverage unavailable"}
        if not output.exists():
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            detail = tail[-1] if tail else f"exit code {proc.returncode}"
            return {"executed": {}, "tests_run": 0, "passed": 0, "failed": 0,
                    "errors": 0, "skipped": 0,
                    "error": f"test runner failed ({detail}); coverage unavailable"}
        try:
            return json.loads(output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {"executed": {}, "tests_run": 0, "passed": 0, "failed": 0,
                    "errors": 0, "skipped": 0,
                    "error": f"could not read coverage output: {exc}"}
