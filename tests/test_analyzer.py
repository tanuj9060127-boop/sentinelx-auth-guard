import unittest

from sentinelx.detector import AuthChange
from sentinelx.analyzer import analyze_auth_changes


class TestAnalyzer(unittest.TestCase):

    def setUp(self):
        self.auth_changes = [
            AuthChange(
                file_path="app/auth.py",
                line_number=10,
                changed_code="check_password(user)",
                change_type="added",
            )
        ]

    def test_auth_change_without_security_tests(self):
        findings = analyze_auth_changes(
            self.auth_changes,
            ["app/auth.py"],
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_auth_change_with_security_tests(self):
        findings = analyze_auth_changes(
            self.auth_changes,
            ["app/auth.py", "tests/test_auth.py"],
        )

        self.assertEqual(len(findings), 0)

    def test_unrelated_changes(self):
        findings = analyze_auth_changes(
            [],
            ["app/dashboard.py"],
        )

        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()