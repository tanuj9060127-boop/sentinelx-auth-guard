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

    # Make sure the base revision exists locally.
    run_git_command(["rev-parse", "--verify", base_branch])

    diff = run_git_command([
        "diff",
        "--no-ext-diff",
        f"{base_branch}...HEAD",
    ])

    changed_files = run_git_command([
        "diff",
        "--name-only",
        f"{base_branch}...HEAD",
    ])

    files = [
        path.strip()
        for path in changed_files.splitlines()
        if path.strip()
    ]

    return diff, files