"""
scanners/secret_scanner.py
--------------------------
Detects hardcoded credentials and secrets embedded directly in source code.

Patterns detected
-----------------
* password  = "..."  / password  = '...'
* api_key   = "..."  / api_key   = '...'
* secret    = "..."  / secret    = '...'
* token     = "..."  / token     = '...'
* auth      = "..."
* private_key / access_key / client_secret  variants

The check is intentionally case-insensitive so common obfuscation
(e.g. PASSWORD, Api_Key) is caught as well.
"""

from __future__ import annotations

import re

from .base_scanner import BaseScanner, Finding

# ---------------------------------------------------------------------------
# Patterns: each tuple is (label, compiled_regex)
# We look for assignment statements where the RHS is a non-empty string literal.
# ---------------------------------------------------------------------------
_PATTERNS: list[tuple[str, re.Pattern]] = [
    (
        "password",
        re.compile(
            r"""(?ix)
            \b(?:password|passwd|pwd)\s*          # keyword
            [=:]\s*                               # assignment / colon
            (?P<q>["'])(?P<val>.+?)(?P=q)         # string literal
            """,
        ),
    ),
    (
        "api_key",
        re.compile(
            r"""(?ix)
            \b(?:api[_\-]?key|apikey)\s*
            [=:]\s*
            (?P<q>["'])(?P<val>.+?)(?P=q)
            """,
        ),
    ),
    (
        "secret",
        re.compile(
            r"""(?ix)
            \b(?:secret(?:[_\-]?key)?|client[_\-]?secret)\s*
            [=:]\s*
            (?P<q>["'])(?P<val>.+?)(?P=q)
            """,
        ),
    ),
    (
        "token",
        re.compile(
            r"""(?ix)
            \b(?:token|auth[_\-]?token|access[_\-]?token|bearer)\s*
            [=:]\s*
            (?P<q>["'])(?P<val>.+?)(?P=q)
            """,
        ),
    ),
    (
        "private / access key",
        re.compile(
            r"""(?ix)
            \b(?:private[_\-]?key|access[_\-]?key|aws[_\-]?secret)\s*
            [=:]\s*
            (?P<q>["'])(?P<val>.+?)(?P=q)
            """,
        ),
    ),
]

# Values that are clearly placeholders — skip them to reduce false positives
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:your[-_]?.*|<.*?>|\*+|xxx+|changeme|replace[-_]?me|todo|none|null|"
    r"example|test|dummy|placeholder|insert[-_]?here)$"
)


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.match(value.strip()))


class SecretScanner(BaseScanner):
    """Scans source files for hardcoded secrets and credentials."""

    def scan(self, file_path: str, content: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = content.splitlines()

        for lineno, line in enumerate(lines, start=1):
            # Skip comment-only lines (Python, JS, Java single-line comments)
            stripped = line.strip()
            if stripped.startswith(("#", "//", "*", "/*")):
                continue

            for label, pattern in _PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue

                value = match.group("val")
                if _is_placeholder(value):
                    continue

                findings.append(
                    Finding(
                        vulnerability_type="Hardcoded Secret",
                        risk_level="High",
                        file_path=file_path,
                        line_number=lineno,
                        code_snippet=line.rstrip(),
                        recommendation=(
                            f"Remove the hardcoded {label} and store it in an "
                            "environment variable (e.g. os.environ['KEY']) or a "
                            "secrets manager such as AWS Secrets Manager / "
                            "HashiCorp Vault."
                        ),
                        extra={"matched_label": label},
                    )
                )
                # One finding per line is enough for readability
                break

        return findings
