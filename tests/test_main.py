import unittest

from sentinelx.main import run_sentinelx


class TestSentinelXIntegration(unittest.TestCase):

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
            "tests/test_auth.py"
        ]

        report = run_sentinelx(diff, changed_files)

        self.assertIn("PASS", report)
        self.assertNotIn("FAIL", report)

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