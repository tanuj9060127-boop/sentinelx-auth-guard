from sentinelx.detector import detect_auth_changes
from sentinelx.analyzer import analyze_auth_changes
from sentinelx.reporter import generate_report


def run_sentinelx(diff: str, changed_files: list[str]) -> str:
    """
    Run the complete SentinelX authentication security analysis.
    """

    # Step 1: Detect authentication-related changes
    auth_changes = detect_auth_changes(diff)

    # Step 2: Analyze the detected changes
    findings = analyze_auth_changes(
        auth_changes,
        changed_files,
    )

    # Step 3: Generate the security report
    report = generate_report(findings)

    return report


if __name__ == "__main__":

    sample_diff = """
--- a/app/auth.py
+++ b/app/auth.py
@@ -10,3 +10,4 @@
 def login(user):
+    password = user.password
     return authenticate(user)
"""

    changed_files = ["app/auth.py"]

    result = run_sentinelx(sample_diff, changed_files)

    print(result)