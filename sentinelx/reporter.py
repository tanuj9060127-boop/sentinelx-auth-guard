from typing import List
from sentinelx.analyzer import SecurityFinding


def generate_report(findings: List[SecurityFinding]) -> str:

    if not findings:
        return (
            "SENTINELX SECURITY REPORT\n"
            "========================\n"
            "PASS: No authentication security issues detected.\n"
        )

    report = [
        "SENTINELX SECURITY REPORT",
        "========================",
        f"Status: FAIL",
        f"Total findings: {len(findings)}",
        "",
    ]

    for index, finding in enumerate(findings, start=1):
        report.extend([
            f"Finding #{index}",
            f"Severity: {finding.severity}",
            f"Issue: {finding.title}",
            f"File: {finding.file_path}",
            f"Explanation: {finding.message}",
            "",
        ])

    return "\n".join(report)