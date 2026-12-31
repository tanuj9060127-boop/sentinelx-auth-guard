
from dataclasses import dataclass
from typing import List, Optional


AUTH_KEYWORDS = (
    "auth",
    "login",
    "logout",
    "password",
    "jwt",
    "token",
    "session",
    "credential",
    "permission",
    "middleware",
)


@dataclass(frozen=True)
class AuthChange:
    """Represents a changed line in authentication-related code."""

    file_path: str
    line_number: int
    changed_code: str
    change_type: str


def is_authentication_related(file_path: str) -> bool:
    """
    Check whether a file is likely related to authentication.

    Uses case-insensitive path matching.
    """

    path = file_path.lower().replace("\\", "/")

    return any(keyword in path for keyword in AUTH_KEYWORDS)


def detect_auth_changes(diff: str) -> List[AuthChange]:
    """
    Detect added and deleted lines in authentication-related
    files from a unified Git diff.

    Returns:
        A list of AuthChange objects.
    """

    changes: List[AuthChange] = []

    current_file: Optional[str] = None
    new_line_number = 0

    for line in diff.splitlines():

        # Identify the destination file in the Git diff.
        if line.startswith("+++ "):

            if line == "+++ /dev/null":
                current_file = None
                continue

            if line.startswith("+++ b/"):
                current_file = line[6:]
            else:
                current_file = line[4:]

            continue

        # Skip source file headers.
        if line.startswith("--- "):
            continue

        # Read the new-file line number from the hunk header.
        if line.startswith("@@"):

            try:
                new_section = line.split("+", 1)[1].split(" ", 1)[0]
                new_line_number = int(new_section.split(",", 1)[0])

            except (IndexError, ValueError):
                new_line_number = 0

            continue

        if current_file is None:
            continue

        # Record added lines.
        if line.startswith("+") and not line.startswith("+++"):

            if is_authentication_related(current_file):
                changes.append(
                    AuthChange(
                        file_path=current_file,
                        line_number=new_line_number,
                        changed_code=line[1:],
                        change_type="added",
                    )
                )

            new_line_number += 1

        # Record deleted lines.
        elif line.startswith("-") and not line.startswith("---"):

            if is_authentication_related(current_file):
                changes.append(
                    AuthChange(
                        file_path=current_file,
                        line_number=new_line_number,
                        changed_code=line[1:],
                        change_type="deleted",
                    )
                )

        # Context lines are unchanged.
        elif line.startswith(" "):
            new_line_number += 1

    return changes
