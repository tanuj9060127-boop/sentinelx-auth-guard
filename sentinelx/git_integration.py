import os
import subprocess
from typing import List, Tuple


def run_git_command(args: List[str]) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout

    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            error.stderr.strip() or "Git command failed"
        )


def get_pull_request_changes(
    base_branch: str = "origin/main",
) -> Tuple[str, List[str]]:

    # Chainguard provides the actual PR base commit.
    # Local execution falls back to the specified Git branch.
    base_revision = os.environ.get(
        "CHAINGUARD_BASE_REVISION"
    ) or base_branch

    # Verify that the base revision exists.
    run_git_command([
        "rev-parse",
        "--verify",
        base_revision,
    ])

    # Analyze the changes between the base and HEAD.
    diff = run_git_command([
        "diff",
        "--no-ext-diff",
        f"{base_revision}...HEAD",
    ])

    changed_files_output = run_git_command([
        "diff",
        "--name-only",
        f"{base_revision}...HEAD",
    ])

    changed_files = [
        path.strip()
        for path in changed_files_output.splitlines()
        if path.strip()
    ]

    return diff, changed_files