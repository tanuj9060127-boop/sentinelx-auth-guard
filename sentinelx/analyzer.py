from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import List, Set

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

    # Collect unique authentication files.
    auth_files: Set[str] = {
        change.file_path
        for change in auth_changes
    }

    for auth_file in sorted(auth_files):

        matching_tests = [
            test_path
            for test_path in changed_files
            if is_auth_security_test(test_path, auth_file)
        ]

        valid_test_found = any(
            validate_security_test(test_path)
            for test_path in matching_tests
        )

        if valid_test_found:
            continue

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
                file_path=auth_file,
            )
        )

    return findings