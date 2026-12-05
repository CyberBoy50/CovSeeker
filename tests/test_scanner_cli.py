"""Scanner orchestration + CLI tests (exit codes, JSON, examples)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from covseeker.scanner import ScanError, scan_project

REPO_ROOT = Path(__file__).resolve().parents[1]
GOOD = REPO_ROOT / "examples" / "good_project"
WEAK = REPO_ROOT / "examples" / "weak_project"


def make_project(files: dict[str, str]) -> Path:
    tmp = tempfile.mkdtemp(prefix="covseeker-test-")
    root = Path(tmp)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def run_cli(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "covseeker", *args],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env=env,
        timeout=120,
    )


class TestScanner(unittest.TestCase):
    def test_good_example_scores_high(self):
        result = scan_project(GOOD)
        self.assertGreaterEqual(result.overall_score, 90)
        self.assertEqual(result.grade, "A")
        self.assertEqual(result.coverage_pct, 100.0)
        self.assertEqual(result.findings, [])

    def test_weak_example_scores_low_with_findings(self):
        result = scan_project(WEAK)
        self.assertLess(result.overall_score, 30)
        self.assertEqual(result.grade, "F")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertTrue({"CS-001", "CS-004", "CS-005", "CS-006", "CS-009"} <= rule_ids)

    def test_no_tests_reported_plainly(self):
        result = scan_project(WEAK)
        self.assertFalse(result.has_tests)
        self.assertTrue(any("no test files" in note for note in result.notes))

    def test_hollow_test_detected(self):
        root = make_project({
            "mod.py": "def f():\n    return 1\n",
            "test_mod.py": (
                "import unittest\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_nothing(self):\n"
                "        self.assertTrue(True)\n"
            ),
        })
        result = scan_project(root)
        self.assertEqual(len(result.test_files), 1)
        self.assertTrue(result.test_files[0].hollow)
        self.assertTrue(any("hollow" in note for note in result.notes))

    def test_real_test_not_hollow(self):
        result = scan_project(GOOD)
        self.assertFalse(result.test_files[0].hollow)
        self.assertGreater(result.test_files[0].assertions, 0)

    def test_worst_file_first(self):
        root = make_project({
            "tested.py": "def f():\n    return 1\n",
            "untested.py": "def g():\n    return 2\n",
            "test_tested.py": (
                "import unittest\nfrom tested import f\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_f(self):\n"
                "        self.assertEqual(f(), 1)\n"
            ),
        })
        result = scan_project(root)
        self.assertEqual(result.files[0].path, "untested.py")
        self.assertEqual(result.files[0].coverage_pct, 0.0)

    def test_skip_tests_zero_coverage(self):
        result = scan_project(GOOD, skip_tests=True)
        self.assertEqual(result.coverage_pct, 0.0)
        self.assertTrue(any("skipped" in note for note in result.notes))

    def test_single_file_scan(self):
        result = scan_project(GOOD / "calculator.py")
        self.assertEqual(len(result.files), 1)
        self.assertEqual(result.files[0].path, "calculator.py")
        self.assertGreater(result.coverage_pct, 0)

    def test_missing_path_raises(self):
        with self.assertRaises(ScanError):
            scan_project(REPO_ROOT / "does-not-exist-xyz")

    def test_empty_dir_raises(self):
        root = make_project({"readme.txt": "hello\n"})
        with self.assertRaises(ScanError):
            scan_project(root)

    def test_non_python_file_raises(self):
        root = make_project({"notes.txt": "hello\n"})
        with self.assertRaises(ScanError):
            scan_project(root / "notes.txt")

    def test_ratio_computed(self):
        result = scan_project(GOOD)
        self.assertGreater(result.test_to_code_ratio, 0)

    def test_rule_filter_applies(self):
        result = scan_project(WEAK, enabled_rules={"CS-001"})
        self.assertEqual({f.rule_id for f in result.findings}, {"CS-001"})

    def test_failing_tests_noted(self):
        root = make_project({
            "mod.py": "def f():\n    return 1\n",
            "test_mod.py": (
                "import unittest\nfrom mod import f\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_f(self):\n"
                "        self.assertEqual(f(), 99)\n"
            ),
        })
        result = scan_project(root)
        self.assertEqual(result.tests_failed, 1)
        self.assertTrue(any("failed" in note for note in result.notes))


class TestCli(unittest.TestCase):
    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CovSeeker", proc.stdout)

    def test_rules_command(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CS-001", proc.stdout)
        self.assertIn("CS-013", proc.stdout)

    def test_good_example_exit_zero(self):
        proc = run_cli("scan", str(GOOD))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Grade: A", proc.stdout)

    def test_weak_example_exit_one(self):
        proc = run_cli("scan", str(WEAK))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("CS-001", proc.stdout)

    def test_fail_on_none_exit_zero(self):
        proc = run_cli("scan", str(WEAK), "--fail-on", "none")
        self.assertEqual(proc.returncode, 0)

    def test_min_score_gate(self):
        proc = run_cli("scan", str(GOOD), "--min-score", "99.9")
        self.assertEqual(proc.returncode, 1)

    def test_min_score_pass(self):
        proc = run_cli("scan", str(GOOD), "--min-score", "50")
        self.assertEqual(proc.returncode, 0)

    def test_missing_path_exit_two(self):
        proc = run_cli("scan", str(REPO_ROOT / "nope-xyz"))
        self.assertEqual(proc.returncode, 2)

    def test_unknown_rule_exit_two(self):
        proc = run_cli("scan", str(GOOD), "--rules", "CS-999")
        self.assertEqual(proc.returncode, 2)

    def test_json_output_parses(self):
        proc = run_cli("scan", str(WEAK), "--format", "json")
        data = json.loads(proc.stdout)
        self.assertIn("overall_score", data)
        self.assertIn("findings", data)
        self.assertTrue(data["findings"])
        self.assertIn("files", data)

    def test_json_good_example(self):
        proc = run_cli("scan", str(GOOD), "--format", "json")
        data = json.loads(proc.stdout)
        self.assertEqual(data["grade"], "A")
        self.assertEqual(data["tests"]["passed"], 8)

    def test_output_file_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli("scan", str(GOOD), "--format", "json", "--output", str(out))
            self.assertEqual(proc.returncode, 0)
            self.assertTrue(out.exists())
            json.loads(out.read_text(encoding="utf-8"))

    def test_rules_filter_via_cli(self):
        proc = run_cli("scan", str(WEAK), "--format", "json", "--rules", "CS-005")
        data = json.loads(proc.stdout)
        self.assertEqual({f["rule"] for f in data["findings"]}, {"CS-005"})

    def test_exclude_rules_via_cli(self):
        proc = run_cli("scan", str(WEAK), "--format", "json", "--exclude-rules", "CS-001,CS-005")
        data = json.loads(proc.stdout)
        rule_ids = {f["rule"] for f in data["findings"]}
        self.assertNotIn("CS-001", rule_ids)
        self.assertNotIn("CS-005", rule_ids)


if __name__ == "__main__":
    unittest.main()
