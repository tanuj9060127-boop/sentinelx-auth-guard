
import tempfile
import unittest

from pathlib import Path

from sentinelx.secret_detector import scan_file


class TestSecretDetector(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_dir = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, content):

        path = self.test_dir / "config.py"

        path.write_text(
            content,
            encoding="utf-8",
        )

        return str(path)

    def test_detect_hardcoded_api_key(self):

        path = self.create_file(
            'API_KEY = "sk_live_example_secret_123456"'
        )

        findings = scan_file(path)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_detect_hardcoded_password(self):

        path = self.create_file(
            'PASSWORD = "admin123456"'
        )

        findings = scan_file(path)

        self.assertEqual(len(findings), 1)

    def test_detect_aws_access_key(self):

        path = self.create_file(
            'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'
        )

        findings = scan_file(path)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_detect_private_key_header(self):

        path = self.create_file(
            'KEY = "-----BEGIN PRIVATE KEY-----"'
        )

        findings = scan_file(path)

        self.assertEqual(len(findings), 1)

    def test_ignore_placeholder_api_key(self):

        path = self.create_file(
            'API_KEY = "YOUR_API_KEY_HERE"'
        )

        findings = scan_file(path)

        self.assertEqual(len(findings), 0)

    def test_ignore_normal_code(self):

        path = self.create_file(
            'username = "tanuj"\nprint(username)'
        )

        findings = scan_file(path)

        self.assertEqual(len(findings), 0)

    def test_report_line_number(self):

        path = self.create_file(
            'name = "app"\n'
            'password = "secret12345"\n'
        )

        findings = scan_file(path)

        self.assertEqual(findings[0].line_number, 2)
    def test_detect_secret_in_added_diff_line(self):

        diff = (
            "diff --git a/app/config.py b/app/config.py\n"
            "--- a/app/config.py\n"
            "+++ b/app/config.py\n"
            "@@ -1,0 +1 @@\n"
            '+API_KEY = "sk_live_example_secret_123456"\n'
        )

        from sentinelx.secret_detector import scan_added_lines

        findings = scan_added_lines(diff)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line_number, 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_ignore_secret_in_removed_diff_line(self):

        diff = (
            "diff --git a/app/config.py b/app/config.py\n"
            "--- a/app/config.py\n"
            "+++ b/app/config.py\n"
            "@@ -1 +0,0 @@\n"
            '-API_KEY = "sk_live_example_secret_123456"\n'
        )

        from sentinelx.secret_detector import scan_added_lines

        findings = scan_added_lines(diff)

        self.assertEqual(len(findings), 0)

    def test_ignore_unchanged_secret_in_diff(self):

        diff = (
            "diff --git a/app/config.py b/app/config.py\n"
            "--- a/app/config.py\n"
            "+++ b/app/config.py\n"
            "@@ -1,2 +1,2 @@\n"
            ' API_KEY = "sk_live_example_secret_123456"\n'
            '+DEBUG = True\n'
        )

        from sentinelx.secret_detector import scan_added_lines

        findings = scan_added_lines(diff)

        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
