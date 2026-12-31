
import tempfile
import unittest

from pathlib import Path

from sentinelx.secret_detector import scan_file, scan_added_lines


class TestSecretDetector(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_dir = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, content):

        path = self.test_dir / "config.py"
        path.write_text(content, encoding="utf-8")

        return str(path)

    def test_detect_hardcoded_api_key(self):

        value = "sk_live_" + "example_secret_123456"
        code = "API" + "_KEY = " + '"' + value + '"'

        findings = scan_file(self.create_file(code))

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_detect_hardcoded_password(self):

        value = "admin" + "123456"
        code = "PASS" + "WORD = " + '"' + value + '"'

        findings = scan_file(self.create_file(code))

        self.assertEqual(len(findings), 1)

    def test_detect_aws_access_key(self):

        value = "AKIA" + "IOSFODNN7EXAMPLE"
        code = "AWS_KEY = " + '"' + value + '"'

        findings = scan_file(self.create_file(code))

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_detect_private_key_header(self):

        value = "-----BEGIN " + "PRIVATE KEY-----"
        code = "KEY = " + '"' + value + '"'

        findings = scan_file(self.create_file(code))

        self.assertEqual(len(findings), 1)

    def test_ignore_placeholder_api_key(self):

        code = 'API_KEY = "YOUR_API_KEY_HERE"'

        findings = scan_file(self.create_file(code))

        self.assertEqual(len(findings), 0)

    def test_ignore_normal_code(self):

        code = 'username = "tanuj"\nprint(username)'

        findings = scan_file(self.create_file(code))

        self.assertEqual(len(findings), 0)

    def test_report_line_number(self):

        value = "secret" + "12345"
        code = 'name = "app"\n' + 'password = "' + value + '"'

        findings = scan_file(self.create_file(code))

        self.assertEqual(findings[0].line_number, 2)

    def test_detect_secret_in_added_diff_line(self):

        value = "sk_live_" + "example_secret_123456"
        added_line = "+" + "API_KEY = " + '"' + value + '"'

        diff = (
            "diff --git a/app/config.py b/app/config.py\n"
            "--- a/app/config.py\n"
            "+++ b/app/config.py\n"
            "@@ -1,0 +1 @@\n"
            + added_line + "\n"
        )

        findings = scan_added_lines(diff)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line_number, 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_ignore_secret_in_removed_diff_line(self):

        value = "sk_live_" + "example_secret_123456"
        removed_line = "-" + "API_KEY = " + '"' + value + '"'

        diff = (
            "diff --git a/app/config.py b/app/config.py\n"
            "--- a/app/config.py\n"
            "+++ b/app/config.py\n"
            "@@ -1 +0,0 @@\n"
            + removed_line + "\n"
        )

        findings = scan_added_lines(diff)

        self.assertEqual(len(findings), 0)

    def test_ignore_unchanged_secret_in_diff(self):

        value = "sk_live_" + "example_secret_123456"
        unchanged_line = " " + "API_KEY = " + '"' + value + '"'

        diff = (
            "diff --git a/app/config.py b/app/config.py\n"
            "--- a/app/config.py\n"
            "+++ b/app/config.py\n"
            "@@ -1,2 +1,2 @@\n"
            + unchanged_line + "\n"
            + "+DEBUG = True\n"
        )

        findings = scan_added_lines(diff)

        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
