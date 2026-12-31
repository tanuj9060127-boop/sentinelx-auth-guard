
from typing import List, Union

from sentinelx.analyzer import SecurityFinding
from sentinelx.secret_detector import SecretFinding


def generate_report(
    findings: List[Union[SecurityFinding, SecretFinding]]
) -> str:

    if not findings:
        return (
            "SENTINELX SECURITY REPORT\n"
            "========================\n"
            "Status: PASS\n"
            "No authentication security issues detected.\n"
            "No exposed-secret issues detected.\n"
        )

    report = [
        "SENTINELX SECURITY REPORT",
        "========================",
        "Status: FAIL",
        f"Total findings: {len(findings)}",
        "",
    ]

    for index, finding in enumerate(findings, start=1):

        report.extend([
            f"Finding #{index}",
            f"Severity: {finding.severity}",
            f"Issue: {finding.title}",
            f"File: {finding.file_path}",
            f"Line: {getattr(finding, 'line_number', 'N/A')}",
            f"Explanation: {finding.message}",
            "",
        ])

    return "\n".join(report)
