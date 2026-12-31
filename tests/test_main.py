import unittest
import tempfile

from pathlib import Path

from sentinelx.main import run_sentinelx


class TestSentinelXIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_dir = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_test_file(self, filename, code):

        path = self.test_dir / filename
        path.write_text(code, encoding="utf-8")

        return str(path)

    def test_auth_change_without_security_tests(self):

        diff = """
--- a/app/auth.py
+++ b/app/auth.py
@@ -10,3 +10,4 @@
 def login(user):
+    password = user.password
     return authenticate(user)
"""

        changed_files = ["app/auth.py"]

        report = run_sentinelx(diff, changed_files)

        self.assertIn("FAIL", report)
        self.assertIn("HIGH", report)
        self.assertIn("app/auth.py", report)

    def test_auth_change_with_security_tests(self):

        test_path = self.create_test_file(
            "test_auth.py",
            """
def test_login_rejects_invalid_password():
    result = login("user", "wrong_password")
    assert result is False
"""
        )

        diff = """
--- a/app/auth.py
+++ b/app/auth.py
@@ -10,3 +10,4 @@
 def login(user):
+    password = user.password
     return authenticate(user)
"""

        changed_files = [
            "app/auth.py",
            test_path,
        ]

        report = run_sentinelx(diff, changed_files)

        self.assertIn("PASS", report)
        self.assertNotIn("FAIL", report)

    def test_auth_change_with_invalid_security_tests(self):

        test_path = self.create_test_file(
            "test_auth.py",
            """
def test_auth():
    assert True
"""
        )

        diff = """
--- a/app/auth.py
+++ b/app/auth.py
@@ -10,3 +10,4 @@
 def login(user):
+    password = user.password
     return authenticate(user)
"""

        changed_files = [
            "app/auth.py",
            test_path,
        ]

        report = run_sentinelx(diff, changed_files)

        self.assertIn("FAIL", report)
        self.assertIn("HIGH", report)

    def test_unrelated_code_change(self):

        diff = """
--- a/app/dashboard.py
+++ b/app/dashboard.py
@@ -10,3 +10,4 @@
 def dashboard():
+    return "Welcome"
"""

        changed_files = ["app/dashboard.py"]

        report = run_sentinelx(diff, changed_files)

        self.assertIn("PASS", report)
        self.assertNotIn("FAIL", report)


if __name__ == "__main__":
    unittest.main()