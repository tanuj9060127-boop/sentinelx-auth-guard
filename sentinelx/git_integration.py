import subprocess
from typing import List, Tuple


def run_git_command(arguments: List[str]) -> str:
    """Execute a Git command and return its output."""

    result = subprocess.run(
        ["git", *arguments],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Git command failed."
        )

    return result.stdout


def get_pull_request_changes(
    base_branch: str = "origin/main",
) -> Tuple[str, List[str]]:
    """
    Retrieve PR changes.

    First try the supplied base branch.
    If unavailable, fall back to the first parent of HEAD,
    as used by merge-commit based CI environments.
    """

    try:
        run_git_command(["rev-parse", "--verify", base_branch])

        diff_range = [f"{base_branch}...HEAD"]

    except RuntimeError:
        try:
            run_git_command(["rev-parse", "--verify", "HEAD^1"])

            diff_range = ["HEAD^1", "HEAD"]

        except RuntimeError as error:
            raise RuntimeError(
                "Could not identify the pull request base revision. "
                "Neither the configured base branch nor HEAD^1 exists."
            ) from error

    diff = run_git_command(["diff", *diff_range])

    changed_files_output = run_git_command(
        ["diff", "--name-only", *diff_range]
    )

    changed_files = [
        path.strip()
        for path in changed_files_output.splitlines()
        if path.strip()
    ]

    return diff, changed_files