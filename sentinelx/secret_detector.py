
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List


@dataclass
class SecretFinding:
    severity: str
    title: str
    file_path: str
    line_number: int
    message: str


# Patterns for common exposed credentials.
SECRET_PATTERNS = [
    (
        "AWS access key",
        "CRITICAL",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "Private key",
        "CRITICAL",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
    ),
    (
        "Hardcoded API key",
        "HIGH",
        re.compile(
            r"""(?i)\b(?:api_key|apikey)\b\s*[:=]\s*["']([^"' \n]{8,})["']"""
        ),
    ),
    (
        "Hardcoded password",
        "HIGH",
        re.compile(
            r"""(?i)\b(?:password|passwd|db_password)\b\s*[:=]\s*["']([^"' \n]{4,})["']"""
        ),
    ),
    (
        "Hardcoded access token",
        "HIGH",
        re.compile(
            r"""(?i)\b(?:access_token|auth_token|secret_key)\b\s*[:=]\s*["']([^"' \n]{8,})["']"""
        ),
    ),
]

PLACEHOLDERS = {
    "",
    "your_api_key",
    "your_api_key_here",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "your_password",
    "your_token",
    "xxx",
    "********",
}


def is_placeholder(value: str) -> bool:
    normalized = value.strip().lower()

    return (
        normalized in PLACEHOLDERS
        or normalized.startswith("your_")
        or normalized.startswith("example_")
        or normalized.startswith("<")
        and normalized.endswith(">")
    )


def scan_file(file_path: str) -> List[SecretFinding]:

    findings = []
    path = Path(file_path)

    if not path.is_file():
        return findings

    try:
        content = path.read_text(
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        return findings

    for line_number, line in enumerate(content.splitlines(), start=1):

        for title, severity, pattern in SECRET_PATTERNS:

            match = pattern.search(line)

            if not match:
                continue

            # AWS keys and private-key headers are matched directly.
            # Other patterns capture the credential value.
            if match.lastindex:
                secret_value = match.group(1)

                if is_placeholder(secret_value):
                    continue

            findings.append(
                SecretFinding(
                    severity=severity,
                    title=f"Potential exposed {title}",
                    file_path=str(path),
                    line_number=line_number,
                    message=(
                        "A possible hardcoded credential was detected. "
                        "Move it to an environment variable or a "
                        "dedicated secret manager. Rotate it if exposed."
                    ),
                )
            )

    return findings


def scan_files(file_paths: List[str]) -> List[SecretFinding]:

    findings = []

    for file_path in sorted(set(file_paths)):
        findings.extend(scan_file(file_path))

    return findings
def scan_added_lines(diff: str) -> List[SecretFinding]:

    findings = []
    current_file = None
    current_line = 0

    for line in diff.splitlines():

        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue

        if line.startswith("@@"):
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)

            if match:
                current_line = int(match.group(1))

            continue

        if line.startswith("+") and not line.startswith("+++"):

            added_code = line[1:]

            if current_file:
                for title, severity, pattern in SECRET_PATTERNS:

                    match = pattern.search(added_code)

                    if not match:
                        continue

                    if match.lastindex:
                        if is_placeholder(match.group(1)):
                            continue

                    findings.append(
                        SecretFinding(
                            severity=severity,
                            title=f"Potential exposed {title}",
                            file_path=current_file,
                            line_number=current_line,
                            message=(
                                "A possible credential was introduced "
                                "in this pull request. Move it to an "
                                "environment variable or secret manager."
                            ),
                        )
                    )

            current_line += 1

        elif not line.startswith("-"):
            if not line.startswith("\\"):
                current_line += 1

    return findings
