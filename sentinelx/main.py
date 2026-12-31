import argparse

from sentinelx.detector import detect_auth_changes
from sentinelx.analyzer import analyze_auth_changes
from sentinelx.secret_detector import scan_added_lines
from sentinelx.reporter import generate_report
from sentinelx.git_integration import get_pull_request_changes


def run_sentinelx(diff: str, changed_files: list[str]) -> str:

    # Authentication security analysis
    auth_changes = detect_auth_changes(diff)

    auth_findings = analyze_auth_changes(
        auth_changes,
        changed_files,
    )

    # Scan only newly added lines for exposed secrets
    secret_findings = scan_added_lines(diff)

    # Combine findings
    all_findings = auth_findings + secret_findings

    return generate_report(all_findings)


def run_git_analysis(base_branch: str = "origin/main") -> int:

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
        description="SentinelX Security Guard"
    )

    parser.add_argument(
        "--base",
        default="origin/main",
        help="Base branch used for comparison",
    )

    args = parser.parse_args()

    raise SystemExit(run_git_analysis(args.base))