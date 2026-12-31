import tempfile
import unittest
from pathlib import Path

from sentinelx.test_validator import validate_security_test


class TestSecurityValidator(unittest.TestCase):

    def test_valid_authentication_security_test(self):

        code = """
def test_login_rejects_invalid_password():
    result = login("user", "wrong_password")
    assert result is False
"""

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test_auth.py"
            path.write_text(code, encoding="utf-8")

            self.assertTrue(validate_security_test(str(path)))

    def test_empty_assertion_is_not_security_test(self):

        code = """
def test_auth():
    assert True
"""

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test_auth.py"
            path.write_text(code, encoding="utf-8")

            self.assertFalse(validate_security_test(str(path)))

    def test_test_without_assertion(self):

        code = """
def test_login():
    login("user", "password")
"""

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test_auth.py"
            path.write_text(code, encoding="utf-8")

            self.assertFalse(validate_security_test(str(path)))

    def test_missing_test_file(self):

        self.assertFalse(
            validate_security_test("missing_test_file.py")
        )

    def test_invalid_python_file(self):

        code = """
def test_login(
    assert True
"""

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test_auth.py"
            path.write_text(code, encoding="utf-8")

            self.assertFalse(validate_security_test(str(path)))


if __name__ == "__main__":
    unittest.main()