"""
security_scorer.py
-------------------
Computes a 0–100 security health score for the scanned repository.

Algorithm
---------
Start from a perfect score of 100 and deduct points for each finding,
weighted by risk level and vulnerability type.  A floor of 0 is applied.

Deductions (configurable via config.py SCORE_DEDUCTIONS):
  • Hardcoded Secret    → -15 per finding
  • SQL Injection Risk  → -10 per finding
  • Dangerous Function  → -8  per finding

Additionally, a small bonus is added when the repository handles many
files without issues (good coverage reward, max +5).
"""

from __future__ import annotations

from config import SCORE_DEDUCTIONS
from scanners.base_scanner import Finding


class SecurityScorer:
    """Calculates a repository security health score."""

    def __init__(self, findings: list[Finding], total_files_scanned: int) -> None:
        self.findings = findings
        self.total_files_scanned = max(total_files_scanned, 1)

    def compute(self) -> int:
        """
        Return an integer score in [0, 100].
        """
        score = 100

        # Deduct for each finding based on its vulnerability type
        for finding in self.findings:
            deduction = SCORE_DEDUCTIONS.get(finding.vulnerability_type, 5)

            # Scale deduction by risk level
            if finding.risk_level == "High":
                deduction = int(deduction * 1.0)
            elif finding.risk_level == "Medium":
                deduction = int(deduction * 0.65)
            else:
                deduction = int(deduction * 0.35)

            score -= deduction

        # Small reward for scanning many files cleanly
        clean_files = self.total_files_scanned - len(
            {f.file_path for f in self.findings}
        )
        bonus = min(5, int(clean_files / max(self.total_files_scanned, 1) * 5))
        score += bonus

        # Ensure a non-zero floor so the progress bar is never completely empty
        # even in the worst case (gives meaningful visual feedback).
        return max(5, min(100, score))

    def breakdown(self) -> dict[str, int]:
        """Return per-vulnerability-type finding counts."""
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.vulnerability_type] = (
                counts.get(finding.vulnerability_type, 0) + 1
            )
        return counts
