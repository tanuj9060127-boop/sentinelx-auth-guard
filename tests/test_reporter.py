import unittest

from sentinelx.analyzer import SecurityFinding
from sentinelx.reporter import generate_report


class TestReporter(unittest.TestCase):

    def test_report_with_findings(self):
        finding = SecurityFinding(
            severity="HIGH",
            title="Authentication change without security tests",
            message="Add authentication security tests.",
            file_path="app/auth.py",
        )

        report = generate_report([finding])

        self.assertIn("FAIL", report)
        self.assertIn("HIGH", report)
        self.assertIn("app/auth.py", report)

    def test_report_without_findings(self):
        report = generate_report([])

        self.assertIn("PASS", report)
        self.assertIn("No authentication security issues detected", report)


if __name__ == "__main__":
    unittest.main()