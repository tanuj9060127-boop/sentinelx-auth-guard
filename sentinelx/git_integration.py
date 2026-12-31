import subprocess
from typing import List, Tuple


def get_git_diff(base_branch: str = "main") -> str:
    """
    Get the actual Git diff between the base branch
    and the current HEAD.
    """

    try:
        result = subprocess.run(
            ["git", "diff", f"{base_branch}...HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )

        return result.stdout

    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            f"Unable to retrieve Git diff: {error.stderr}"
        )


def get_changed_files(base_branch: str = "main") -> List[str]:
    """
    Get the list of files modified in the current branch.
    """

    try:
        result = subprocess.run(
            [
                "git",
                "diff",
                "--name-only",
                f"{base_branch}...HEAD",
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        return [
            file_path
            for file_path in result.stdout.splitlines()
            if file_path.strip()
        ]

    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            f"Unable to retrieve changed files: {error.stderr}"
        )


def get_pull_request_changes(
    base_branch: str = "main",
) -> Tuple[str, List[str]]:

    diff = get_git_diff(base_branch)
    changed_files = get_changed_files(base_branch)

    return diff, changed_files