"""
main.py
-------
Security Scanning Agent — entry point.

Usage
-----
    # Basic scan (reads GITHUB_TOKEN and GITHUB_REPO from .env / env vars)
    python main.py

    # Scan and post the report to a pull request
    python main.py --pr 42

    # Override repo / branch on the command line
    python main.py --repo owner/my-repo --branch develop --pr 7
"""

from __future__ import annotations

import argparse
import logging
import sys

from config import GITHUB_BRANCH, GITHUB_REPO
from github_connector import GitHubConnector
from pr_commenter import PRCommenter
from report_generator import ReportGenerator
from scanners import DangerousFunctionsScanner, SQLInjectionScanner, SecretScanner
from scanners.base_scanner import Finding
from security_scorer import SecurityScorer

# ── Logging setup ──────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


# ── Agent class ────────────────────────────────────────────────────────────────

class SecurityScanningAgent:
    """
    Orchestrates the full security scanning workflow:
      1. Connect to GitHub repository
      2. Fetch source files
      3. Run all scanners against every file
      4. Compute a security health score
      5. Generate and display the report
      6. (Optional) Post the report to a GitHub pull request
    """

    def __init__(self, repo: str, branch: str) -> None:
        self.repo = repo
        self.branch = branch
        self.connector = GitHubConnector(repo=repo)
        self.scanners = [
            SecretScanner(),
            SQLInjectionScanner(),
            DangerousFunctionsScanner(),
        ]

    # ── Core workflow ────────────────────────────────────────────────────────────

    def _scan_file(self, file_path: str, content: str) -> list[Finding]:
        """Run all active scanners against a single file."""
        findings: list[Finding] = []
        for scanner in self.scanners:
            try:
                results = scanner.scan(file_path, content)
                findings.extend(results)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Scanner %s raised an error on '%s': %s",
                    type(scanner).__name__,
                    file_path,
                    exc,
                )
        return findings

    def run(self, pr_number: int | None = None) -> int:
        """
        Execute the full scan and optionally post to a PR.

        Returns the computed security score (int).
        """
        logger.info("Starting security scan for '%s' (branch: %s)", self.repo, self.branch)

        all_findings: list[Finding] = []
        files_scanned = 0

        # ── Fetch and scan files ─────────────────────────────────────────────────
        for file_path, content in self.connector.iter_source_files(self.branch):
            files_scanned += 1
            logger.info("[%03d] Scanning: %s", files_scanned, file_path)
            findings = self._scan_file(file_path, content)
            if findings:
                logger.info(
                    "      └─ %d issue(s) found.", len(findings)
                )
            all_findings.extend(findings)

        if files_scanned == 0:
            logger.warning(
                "No scannable files were found. "
                "Check the repository name, branch, and supported extensions."
            )

        # ── Score ────────────────────────────────────────────────────────────────
        scorer = SecurityScorer(all_findings, files_scanned)
        score = scorer.compute()
        breakdown = scorer.breakdown()

        logger.info("Scan complete. Files: %d | Findings: %d | Score: %d/100",
                    files_scanned, len(all_findings), score)

        if breakdown:
            for vuln_type, count in breakdown.items():
                logger.info("  %-30s %d finding(s)", vuln_type, count)

        # ── Report ───────────────────────────────────────────────────────────────
        generator = ReportGenerator(all_findings, score, self.repo)
        generator.print_report()

        # ── Optional PR comment ──────────────────────────────────────────────────
        if pr_number is not None:
            md_report = generator.generate_markdown_report()
            commenter = PRCommenter(self.connector)
            try:
                commenter.post(pr_number, md_report)
                print(f"✅  Security report posted to PR #{pr_number}.")
            except Exception as exc:  # noqa: BLE001
                logger.error("Failed to post PR comment: %s", exc)

        return score


# ── CLI ────────────────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Security Scanning Agent for GitHub repositories",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py
  python main.py --pr 42
  python main.py --repo owner/my-repo --branch develop
  python main.py --repo owner/my-repo --branch feat/login --pr 7
        """,
    )
    parser.add_argument(
        "--repo",
        default=GITHUB_REPO,
        help="GitHub repository in 'owner/repo' format (default: GITHUB_REPO env var)",
    )
    parser.add_argument(
        "--branch",
        default=GITHUB_BRANCH,
        help="Branch to scan (default: GITHUB_BRANCH env var or 'main')",
    )
    parser.add_argument(
        "--pr",
        type=int,
        default=None,
        metavar="PR_NUMBER",
        help="Post the report as a comment on this pull request number",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()

    if not args.repo:
        print(
            "Error: No repository specified.\n"
            "Set the GITHUB_REPO environment variable or use --repo owner/repo.",
            file=sys.stderr,
        )
        sys.exit(1)

    agent = SecurityScanningAgent(repo=args.repo, branch=args.branch)
    score = agent.run(pr_number=args.pr)

    # Exit with non-zero code when score is critically low (useful in CI pipelines)
    if score < 30:
        sys.exit(2)


if __name__ == "__main__":
    main()
