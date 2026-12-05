"""Scoring math tests."""

import unittest

from covseeker import scoring
from covseeker.models import FileReport, Finding, TestFileReport


def finding(severity, path="a.py"):
    return Finding(rule_id="CS-001", name="x", severity=severity, path=path, line=1, evidence="e")


class TestGrades(unittest.TestCase):
    def test_grade_a(self):
        self.assertEqual(scoring.grade_for(90), "A")
        self.assertEqual(scoring.grade_for(100), "A")

    def test_grade_b(self):
        self.assertEqual(scoring.grade_for(80), "B")
        self.assertEqual(scoring.grade_for(89.9), "B")

    def test_grade_c(self):
        self.assertEqual(scoring.grade_for(70), "C")

    def test_grade_d(self):
        self.assertEqual(scoring.grade_for(60), "D")

    def test_grade_f(self):
        self.assertEqual(scoring.grade_for(59.9), "F")
        self.assertEqual(scoring.grade_for(0), "F")


class TestSecurityScore(unittest.TestCase):
    def test_no_findings_is_100(self):
        self.assertEqual(scoring.security_score([]), 100.0)

    def test_critical_penalty(self):
        self.assertEqual(scoring.security_score([finding("critical")]), 75.0)

    def test_high_penalty(self):
        self.assertEqual(scoring.security_score([finding("high")]), 85.0)

    def test_medium_penalty(self):
        self.assertEqual(scoring.security_score([finding("medium")]), 93.0)

    def test_penalties_stack(self):
        score = scoring.security_score([finding("critical"), finding("high"), finding("medium")])
        self.assertEqual(score, 100.0 - 25 - 15 - 7)

    def test_score_floors_at_zero(self):
        self.assertEqual(scoring.security_score([finding("critical")] * 10), 0.0)


class TestFileScore(unittest.TestCase):
    def test_file_score_is_coverage_without_findings(self):
        report = FileReport(path="a.py", executable_lines=10, covered_lines=8, coverage_pct=80.0)
        self.assertEqual(scoring.file_score(report, []), 80.0)

    def test_file_score_subtracts_own_findings_only(self):
        report = FileReport(path="a.py", executable_lines=10, covered_lines=10, coverage_pct=100.0)
        findings = [finding("high", "a.py"), finding("critical", "b.py")]
        self.assertEqual(scoring.file_score(report, findings), 85.0)

    def test_file_score_floors_at_zero(self):
        report = FileReport(path="a.py", executable_lines=10, covered_lines=1, coverage_pct=10.0)
        self.assertEqual(scoring.file_score(report, [finding("critical", "a.py")]), 0.0)


class TestTestQualityScore(unittest.TestCase):
    def test_no_tests_is_zero(self):
        self.assertEqual(scoring.test_quality_score([], 0.0), 0.0)

    def test_perfect_quality(self):
        tests = [TestFileReport(path="t.py", test_methods=4, assertions=12, imports_project=True)]
        self.assertEqual(scoring.test_quality_score(tests, 0.5), 100.0)

    def test_hollow_tests_penalised(self):
        good = [TestFileReport(path="t.py", test_methods=4, assertions=12, imports_project=True)]
        hollow = [TestFileReport(path="t.py", test_methods=4, assertions=12, imports_project=False)]
        self.assertLess(
            scoring.test_quality_score(hollow, 0.5),
            scoring.test_quality_score(good, 0.5),
        )

    def test_low_ratio_penalised(self):
        tests = [TestFileReport(path="t.py", test_methods=4, assertions=12, imports_project=True)]
        self.assertLess(scoring.test_quality_score(tests, 0.05), 100.0)

    def test_few_assertions_penalised(self):
        tests = [TestFileReport(path="t.py", test_methods=10, assertions=2, imports_project=True)]
        self.assertLess(scoring.test_quality_score(tests, 0.5), 100.0)

    def test_zero_methods_no_crash(self):
        tests = [TestFileReport(path="t.py", test_methods=0, assertions=0, imports_project=True)]
        self.assertGreaterEqual(scoring.test_quality_score(tests, 0.1), 0.0)


class TestOverallScore(unittest.TestCase):
    def test_all_perfect_is_100(self):
        self.assertEqual(scoring.overall_score(100, 100, 100), 100.0)

    def test_all_zero_is_0(self):
        self.assertEqual(scoring.overall_score(0, 0, 0), 0.0)

    def test_weights(self):
        # coverage 50%, test quality 25%, security 25%
        self.assertEqual(scoring.overall_score(80, 40, 60), 0.5 * 80 + 0.25 * 40 + 0.25 * 60)

    def test_coverage_dominates(self):
        self.assertGreater(scoring.overall_score(100, 0, 0), scoring.overall_score(0, 100, 0))


if __name__ == "__main__":
    unittest.main()
