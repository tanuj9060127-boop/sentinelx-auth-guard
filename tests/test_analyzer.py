
import unittest
import tempfile

from pathlib import Path

from sentinelx.detector import AuthChange
from sentinelx.analyzer import analyze_auth_changes


class TestAnalyzer(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_dir = Path(self.temp_dir.name)

        self.auth_changes = [
            AuthChange(
                file_path="app/auth.py",
                line_number=10,
                changed_code="check_password(user)",
                change_type="added",
            )
        ]

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_test_file(self, filename, code):

        path = self.test_dir / filename
        path.write_text(code, encoding="utf-8")

        return str(path)

    def test_auth_change_without_security_tests(self):

        findings = analyze_auth_changes(
            self.auth_changes,
            ["app/auth.py"],
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_auth_change_with_valid_security_tests(self):

        test_path = self.create_test_file(
            "test_auth.py",
            """
def test_login_rejects_invalid_password():
    result = login("user", "wrong_password")
    assert result is False
"""
        )

        findings = analyze_auth_changes(
            self.auth_changes,
            ["app/auth.py", test_path],
        )

        self.assertEqual(len(findings), 0)

    def test_unrelated_changes(self):

        findings = analyze_auth_changes(
            [],
            ["app/dashboard.py"],
        )

        self.assertEqual(len(findings), 0)

    def test_unrelated_dashboard_test_does_not_pass(self):

        dashboard_test = self.create_test_file(
            "test_dashboard.py",
            """
def test_dashboard():
    assert True
"""
        )

        findings = analyze_auth_changes(
            self.auth_changes,
            ["app/auth.py", dashboard_test],
        )

        self.assertEqual(len(findings), 1)

    def test_matching_authentication_test_passes(self):

        test_path = self.create_test_file(
            "test_auth.py",
            """
def test_login_rejects_invalid_password():
    result = login("user", "wrong_password")
    assert result is False
"""
        )

        findings = analyze_auth_changes(
            self.auth_changes,
            ["app/auth.py", test_path],
        )

        self.assertEqual(len(findings), 0)

    def test_multiple_auth_files_without_tests(self):

        changes = [
            AuthChange(
                file_path="app/auth.py",
                line_number=10,
                changed_code="login()",
                change_type="added",
            ),
            AuthChange(
                file_path="app/login.py",
                line_number=20,
                changed_code="verify_password()",
                change_type="added",
            ),
        ]

        findings = analyze_auth_changes(
            changes,
            ["app/auth.py", "app/login.py"],
        )

        self.assertEqual(len(findings), 2)

    def test_multiple_auth_files_with_matching_tests(self):

        auth_test = self.create_test_file(
            "test_auth.py",
            """
def test_authentication_rejects_invalid_credentials():
    result = authenticate("user", "wrong_password")
    assert result is False
"""
        )

        login_test = self.create_test_file(
            "test_login.py",
            """
def test_login_rejects_invalid_password():
    result = login("user", "wrong_password")
    assert result is False
"""
        )

        changes = [
            AuthChange(
                file_path="app/auth.py",
                line_number=10,
                changed_code="login()",
                change_type="added",
            ),
            AuthChange(
                file_path="app/login.py",
                line_number=20,
                changed_code="verify_password()",
                change_type="added",
            ),
        ]

        findings = analyze_auth_changes(
            changes,
            [
                "app/auth.py",
                "app/login.py",
                auth_test,
                login_test,
            ],
        )

        self.assertEqual(len(findings), 0)

    def test_unrelated_test_does_not_cover_auth_change(self):

        dashboard_test = self.create_test_file(
            "test_dashboard.py",
            """
def test_dashboard():
    assert 1 == 1
"""
        )

        profile_test = self.create_test_file(
            "test_profile.py",
            """
def test_profile():
    assert 1 == 1
"""
        )

        findings = analyze_auth_changes(
            self.auth_changes,
            [
                "app/auth.py",
                dashboard_test,
                profile_test,
            ],
        )

        self.assertEqual(len(findings), 1)

    def test_matching_test_with_only_assert_true_fails(self):

        test_path = self.create_test_file(
            "test_auth.py",
            """
def test_auth():
    assert True
"""
        )

        findings = analyze_auth_changes(
            self.auth_changes,
            ["app/auth.py", test_path],
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    # NEW TEST: Check duplicate findings for the same authentication file

    def test_multiple_changes_in_same_auth_file_generate_one_finding(self):

        changes = [
            AuthChange(
                file_path="app/auth.py",
                line_number=10,
                changed_code="login()",
                change_type="added",
            ),
            AuthChange(
                file_path="app/auth.py",
                line_number=20,
                changed_code="verify_password()",
                change_type="added",
            ),
            AuthChange(
                file_path="app/auth.py",
                line_number=30,
                changed_code="check_session()",
                change_type="modified",
            ),
        ]

        findings = analyze_auth_changes(
            changes,
            ["app/auth.py"],
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].title,
            "Authentication change without valid security tests",
        )


if __name__ == "__main__":
    unittest.main()
