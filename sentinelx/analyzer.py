from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import List

from sentinelx.detector import AuthChange
from sentinelx.test_validator import validate_security_test


@dataclass
class SecurityFinding:
    severity: str
    title: str
    message: str
    file_path: str


def is_auth_security_test(
    test_path: str,
    auth_file_path: str,
) -> bool:

    path = test_path.lower().replace("\\", "/")
    auth_path = auth_file_path.lower().replace("\\", "/")

    test_name = PurePosixPath(path).name
    auth_name = PurePosixPath(auth_path).stem

    if not test_name.startswith("test_"):
        return False

    if not test_name.endswith(".py"):
        return False

    auth_keywords = (
        "auth",
        "login",
        "logout",
        "session",
        "permission",
        "token",
        "password",
        "credential",
    )

    return (
        test_name == f"test_{auth_name}.py"
        or any(keyword in test_name for keyword in auth_keywords)
    )


def analyze_auth_changes(
    auth_changes: List[AuthChange],
    changed_files: List[str],
) -> List[SecurityFinding]:

    findings = []

    if not auth_changes:
        return findings

    for change in auth_changes:

        matching_tests = [
            test_path
            for test_path in changed_files
            if is_auth_security_test(test_path, change.file_path)
        ]

        valid_test_found = any(
            validate_security_test(test_path)
            for test_path in matching_tests
        )

        if not valid_test_found:

            if matching_tests:
                message = (
                    "An authentication-related test file was changed, "
                    "but it does not contain a valid security assertion. "
                    "Add meaningful authentication security checks."
                )
            else:
                message = (
                    "Authentication-related code was modified, but "
                    "no corresponding security test file was changed. "
                    "Add or update relevant authentication security tests."
                )

            findings.append(
                SecurityFinding(
                    severity="HIGH",
                    title="Authentication change without valid security tests",
                    message=message,
                    file_path=change.file_path,
                )
            )

    return findings