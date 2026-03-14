"""
report_generator.py
--------------------
Transforms a list of Finding objects into:
  1. A human-readable text report (printed to stdout / returned as string)
  2. A Markdown-formatted report (for GitHub PR comments)
"""

from __future__ import annotations

import textwrap
from collections import defaultdict

from scanners.base_scanner import Finding

# Risk → display colour prefix (terminal)
_RISK_PREFIX = {
    "High": "\033[91m[High Risk]\033[0m",      # red
    "Medium": "\033[93m[Medium Risk]\033[0m",   # yellow
    "Low": "\033[94m[Low Risk]\033[0m",         # blue
}

_RISK_EMOJI = {
    "High": "🔴",
    "Medium": "🟡",
    "Low": "🔵",
}


class ReportGenerator:
    """Produces security reports from a list of Finding objects."""

    def __init__(self, findings: list[Finding], score: int, repo: str) -> None:
        self.findings = findings
        self.score = score
        self.repo = repo

    # ── Helpers ─────────────────────────────────────────────────────────────────

    def _group_by_type(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = defaultdict(list)
        for f in self.findings:
            grouped[f.vulnerability_type].append(f)
        return grouped

    def _score_bar(self, width: int = 20) -> str:
        filled = int(self.score / 100 * width)
        bar = "█" * filled + "░" * (width - filled)
        return f"[{bar}] {self.score}/100"

    # ── Plain-text report (terminal) ─────────────────────────────────────────────

    def generate_text_report(self) -> str:
        lines: list[str] = []
        sep = "=" * 65

        lines.append(sep)
        lines.append("           SECURITY ANALYSIS REPORT")
        lines.append(f"           Repository : {self.repo}")
        lines.append(sep)

        indent = "  "                # two-space base indent
        wrap_width = 80              # terminal column width
        cont_indent = " " * 20      # continuation indent aligns after "Recommendation : "

        if not self.findings:
            lines.append("\n✅  No vulnerabilities detected. Repository looks clean!\n")
        else:
            grouped = self._group_by_type()
            for vuln_type, items in grouped.items():
                lines.append(f"\n── {vuln_type} ({len(items)} finding(s)) " + "─" * 20)
                for finding in items:
                    prefix = _RISK_PREFIX.get(finding.risk_level, "[Risk]")
                    lines.append(f"\n  {prefix} {finding.vulnerability_type}")
                    lines.append(f"  File           : {finding.file_path}")
                    lines.append(f"  Line           : {finding.line_number}")
                    # Wrap long code snippets cleanly
                    code_line = finding.code_snippet.strip()
                    wrapped_code = textwrap.fill(
                        code_line,
                        width=wrap_width,
                        initial_indent="  Code           : ",
                        subsequent_indent=cont_indent,
                    )
                    lines.append(wrapped_code)
                    # Wrap long recommendation text cleanly
                    wrapped_rec = textwrap.fill(
                        finding.recommendation,
                        width=wrap_width,
                        initial_indent="  Recommendation : ",
                        subsequent_indent=cont_indent,
                    )
                    lines.append(wrapped_rec)

        lines.append(f"\n{sep}")
        lines.append("  SECURITY HEALTH SCORE")
        lines.append(f"  {self._score_bar()}")
        score_label = (
            "Excellent" if self.score >= 85 else
            "Good"      if self.score >= 65 else
            "Fair"      if self.score >= 45 else
            "Poor"
        )
        lines.append(f"  Status : {score_label}")
        lines.append(sep + "\n")

        return "\n".join(lines)

    # ── Markdown report (GitHub PR comment) ─────────────────────────────────────

    def generate_markdown_report(self) -> str:
        md: list[str] = []

        md.append("## 🔐 Security Analysis Report")
        md.append(f"**Repository:** `{self.repo}`\n")

        # Summary table
        grouped = self._group_by_type()
        total = len(self.findings)

        md.append("### Summary")
        md.append("| Vulnerability Type | Count |")
        md.append("|---|---|")
        for vuln_type, items in grouped.items():
            emoji = _RISK_EMOJI.get(items[0].risk_level, "⚪")
            md.append(f"| {emoji} {vuln_type} | {len(items)} |")
        md.append(f"| **Total** | **{total}** |\n")

        # Detailed findings
        if self.findings:
            md.append("### Detailed Findings\n")
            for i, finding in enumerate(self.findings, start=1):
                emoji = _RISK_EMOJI.get(finding.risk_level, "⚪")
                md.append(
                    f"#### {i}. {emoji} [{finding.risk_level} Risk] {finding.vulnerability_type}"
                )
                md.append(f"- **File:** `{finding.file_path}`")
                md.append(f"- **Line:** {finding.line_number}")
                md.append(f"- **Code:**\n  ```\n  {finding.code_snippet.strip()}\n  ```")
                md.append(f"- **Recommendation:** {finding.recommendation}\n")
        else:
            md.append("### ✅ No vulnerabilities detected!\n")

        # Score
        score_label = (
            "Excellent" if self.score >= 85 else
            "Good"      if self.score >= 65 else
            "Fair"      if self.score >= 45 else
            "Poor"
        )
        score_emoji = (
            "✅" if self.score >= 85 else
            "🟢" if self.score >= 65 else
            "🟡" if self.score >= 45 else
            "🔴"
        )
        md.append("---")
        md.append(f"### {score_emoji} Security Health Score: **{self.score}/100** — {score_label}")
        md.append(
            "> *Generated by the [Security Scanning Agent](https://github.com/your-org/security-agent)*"
        )

        return "\n".join(md)

    def print_report(self) -> None:
        """Print the text report to standard output."""
        print(self.generate_text_report())
