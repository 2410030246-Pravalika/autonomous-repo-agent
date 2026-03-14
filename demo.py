"""
demo.py
-------
Offline demonstration of the Security Scanning Agent.

Runs all scanners against the bundled sample vulnerable files in
samples/ without making any GitHub API calls.  Great for local testing.

Usage
-----
    python demo.py
"""

from __future__ import annotations

import os
from pathlib import Path

from report_generator import ReportGenerator
from scanners import DangerousFunctionsScanner, SQLInjectionScanner, SecretScanner
from scanners.base_scanner import Finding
from security_scorer import SecurityScorer

SAMPLE_DIR = Path(__file__).parent / "samples"

SCANNERS = [
    SecretScanner(),
    SQLInjectionScanner(),
    DangerousFunctionsScanner(),
]


def scan_local_files() -> tuple[list[Finding], int]:
    all_findings: list[Finding] = []
    files_scanned = 0

    for sample_file in sorted(SAMPLE_DIR.glob("*")):
        if not sample_file.suffix in (".py", ".js", ".java"):
            continue

        content = sample_file.read_text(encoding="utf-8", errors="replace")
        files_scanned += 1
        print(f"  Scanning: {sample_file.name}")

        for scanner in SCANNERS:
            results = scanner.scan(str(sample_file.relative_to(Path(__file__).parent)), content)
            all_findings.extend(results)

    scorer = SecurityScorer(all_findings, files_scanned)
    score = scorer.compute()
    return all_findings, score


def main() -> None:
    print("\n" + "=" * 65)
    print("  SECURITY SCANNING AGENT — OFFLINE DEMO")
    print("=" * 65 + "\n")

    if not SAMPLE_DIR.exists():
        print(f"Sample directory not found: {SAMPLE_DIR}")
        return

    findings, score = scan_local_files()
    generator = ReportGenerator(findings, score, repo="local/sample-files")
    generator.print_report()


if __name__ == "__main__":
    main()
