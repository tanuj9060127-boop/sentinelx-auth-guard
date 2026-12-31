
import unittest

from sentinelx.detector import (
    AuthChange,
    detect_auth_changes,
    is_authentication_related,
)


class TestAuthDetector(unittest.TestCase):

    def test_authentication_file_detection(self):
        self.assertTrue(
            is_authentication_related("src/auth/login.py")
        )

    def test_unrelated_file_detection(self):
        self.assertFalse(
            is_authentication_related("src/dashboard.py")
        )

    def test_detect_added_authentication_code(self):

        diff = """\
diff --git a/src/auth/login.py b/src/auth/login.py
index 1234567..abcdef0 100644
--- a/src/auth/login.py
+++ b/src/auth/login.py
@@ -1,2 +1,3 @@
 import jwt
+verify_signature = False
 return user
"""

        changes = detect_auth_changes(diff)

        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].change_type, "added")
        self.assertEqual(
            changes[0].changed_code,
            "verify_signature = False",
        )

    def test_ignore_unrelated_file(self):

        diff = """\
diff --git a/src/dashboard.py b/src/dashboard.py
--- a/src/dashboard.py
+++ b/src/dashboard.py
@@ -1 +1,2 @@
 print("Dashboard")
+print("Welcome")
"""

        changes = detect_auth_changes(diff)

        self.assertEqual(len(changes), 0)


if __name__ == "__main__":
    unittest.main()
