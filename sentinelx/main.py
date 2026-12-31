import argparse

from sentinelx.detector import detect_auth_changes
from sentinelx.analyzer import analyze_auth_changes
from sentinelx.reporter import generate_report
from sentinelx.git_integration import get_pull_request_changes


def run_sentinelx(diff: str, changed_files: list[str]) -> str:
    """
    Analyze Git changes for authentication security risks.
    """

    auth_changes = detect_auth_changes(diff)

    findings = analyze_auth_changes(
        auth_changes,
        changed_files,
    )

    return generate_report(findings)


def run_git_analysis(base_branch: str = "origin/main") -> int:
    """
    Retrieve actual Git changes and run SentinelX.
    """

    try:
        diff, changed_files = get_pull_request_changes(base_branch)

        report = run_sentinelx(diff, changed_files)

        print(report)

        if "Status: FAIL" in report:
            return 1

        return 0

    except RuntimeError as error:
        print(f"SENTINELX ERROR: {error}")
        return 2


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="SentinelX Authentication Security Guard"
    )

    parser.add_argument(
        "--base",
        default="origin/main",
        help="Base branch used for comparison",
    )

    args = parser.parse_args()

    raise SystemExit(run_git_analysis(args.base))