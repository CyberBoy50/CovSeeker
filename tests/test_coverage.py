"""Coverage computation tests (executable lines + traced test runs)."""

import tempfile
import unittest
from pathlib import Path

from covseeker.coverage import executable_lines, run_coverage


def make_project(files: dict[str, str]) -> Path:
    tmp = tempfile.mkdtemp(prefix="covseeker-test-")
    root = Path(tmp)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


class TestExecutableLines(unittest.TestCase):
    def test_simple_function(self):
        lines = executable_lines("def f():\n    return 1\n")
        self.assertIn(1, lines)
        self.assertIn(2, lines)

    def test_blank_and_comment_lines_excluded(self):
        lines = executable_lines("x = 1\n\n# comment\ny = 2\n")
        self.assertEqual(lines, {1, 4})

    def test_syntax_error_returns_empty(self):
        self.assertEqual(executable_lines("def broken(:\n"), set())

    def test_nested_function_lines_included(self):
        lines = executable_lines("def outer():\n    def inner():\n        return 2\n    return inner()\n")
        self.assertTrue({1, 2, 3, 4} <= lines)

    def test_no_line_zero(self):
        self.assertNotIn(0, executable_lines("x = 1\n"))


class TestRunCoverage(unittest.TestCase):
    def test_covered_module_lines_recorded(self):
        root = make_project({
            "calc.py": "def add(a, b):\n    return a + b\n",
            "test_calc.py": (
                "import unittest\nfrom calc import add\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(1, 2), 3)\n"
            ),
        })
        result = run_coverage(root)
        self.assertEqual(result["tests_run"], 1)
        self.assertEqual(result["passed"], 1)
        self.assertIn(2, result["executed"]["calc.py"])

    def test_untested_branch_not_recorded(self):
        root = make_project({
            "mod.py": "def f(x):\n    if x:\n        return 1\n    return 2\n",
            "test_mod.py": (
                "import unittest\nfrom mod import f\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_f(self):\n"
                "        self.assertEqual(f(True), 1)\n"
            ),
        })
        result = run_coverage(root)
        executed = set(result["executed"]["mod.py"])
        self.assertIn(3, executed)
        self.assertNotIn(4, executed)

    def test_failing_test_counted(self):
        root = make_project({
            "mod.py": "def f():\n    return 1\n",
            "test_mod.py": (
                "import unittest\nfrom mod import f\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_f(self):\n"
                "        self.assertEqual(f(), 2)\n"
            ),
        })
        result = run_coverage(root)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["passed"], 0)

    def test_no_tests_runs_cleanly(self):
        root = make_project({"mod.py": "def f():\n    return 1\n"})
        result = run_coverage(root)
        self.assertEqual(result["tests_run"], 0)
        self.assertEqual(result["executed"], {})

    def test_tests_in_subdirectory(self):
        root = make_project({
            "calc.py": "def add(a, b):\n    return a + b\n",
            "tests/test_calc.py": (
                "import unittest\nfrom calc import add\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 2), 4)\n"
            ),
        })
        result = run_coverage(root)
        self.assertEqual(result["tests_run"], 1)
        self.assertIn("calc.py", result["executed"])

    def test_broken_test_file_reported(self):
        root = make_project({
            "mod.py": "def f():\n    return 1\n",
            "test_mod.py": "import nonexistent_module_xyz\n",
        })
        result = run_coverage(root)
        self.assertIsNotNone(result["error"])


if __name__ == "__main__":
    unittest.main()
