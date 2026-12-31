from dataclasses import dataclass
from typing import List

from sentinelx.detector import AuthChange


@dataclass
class SecurityFinding:
    severity: str
    title: str
    message: str
    file_path: str


def analyze_auth_changes(
    auth_changes: List[AuthChange],
    changed_files: List[str],
) -> List[SecurityFinding]:

    findings = []

    if not auth_changes:
        return findings

    security_tests_changed = any(
        "test" in path.lower()
        and any(
            keyword in path.lower()
            for keyword in ("auth", "login", "security", "session", "permission")
        )
        for path in changed_files
    )

    if not security_tests_changed:
        for change in auth_changes:
            findings.append(
                SecurityFinding(
                    severity="HIGH",
                    title="Authentication change without security tests",
                    message=(
                        "Authentication-related code was modified, but no "
                        "corresponding security test file was changed. "
                        "Add or update tests for authentication and authorization."
                    ),
                    file_path=change.file_path,
                )
            )

    return findings