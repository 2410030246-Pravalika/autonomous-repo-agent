"""
scanners/sql_injection_scanner.py
----------------------------------
Detects string-concatenated SQL queries that are vulnerable to SQL injection.

Patterns detected
-----------------
* Direct string concatenation:
    query = "SELECT * FROM users WHERE id=" + user_id
    sql   = "DELETE FROM t WHERE k='" + val + "'"
* Python f-string SQL:
    cursor.execute(f"SELECT * FROM users WHERE id={user_id}")
* % / .format() interpolation in SQL strings:
    query = "SELECT * FROM orders WHERE id=%s" % order_id   ← safe (parameterized)
    query = "SELECT * FROM orders WHERE id=" + str(x)       ← unsafe
"""

from __future__ import annotations

import re

from .base_scanner import BaseScanner, Finding

# ---------------------------------------------------------------------------
# Shared: SQL keyword that opens a statement
# ---------------------------------------------------------------------------
_SQL_START = r"(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE|TRUNCATE)"

# Pattern 1 – string concatenation  ("... SQL ..." + variable)
_CONCAT_RE = re.compile(
    rf"""(?ix)
    (?:query|sql|statement|cmd|command|cursor\.execute)\s*
    (?:[+\-]?=|=)\s*                         # assignment
    (?P<q>["'])                              # opening quote
    (?:[^"']*\b{_SQL_START}\b[^"']*)         # SQL keyword inside literal
    (?P=q)                                   # closing quote
    \s*\+                                    # string concatenation operator
    """,
)

# Pattern 2 – f-string SQL  (f"... {variable} ...")
_FSTRING_RE = re.compile(
    rf"""(?ix)
    (?:query|sql|statement|cmd|command|cursor\.execute)\s*
    (?:[+\-]?=|=)\s*
    f(?P<q>["'])                             # f-string
    [^{{]*\b{_SQL_START}\b                   # SQL keyword
    [^{{]*\{{[^}}]+\}}                       # at least one interpolation
    """,
)

# Pattern 3 – .format() SQL
_FORMAT_RE = re.compile(
    rf"""(?ix)
    (?:query|sql|statement|cmd|command)\s*
    (?:[+\-]?=|=)\s*
    (?P<q>["'])
    [^"']*\b{_SQL_START}\b[^"']*
    (?P=q)
    \.format\s*\(
    """,
)

# Pattern 4 – % string formatting with SQL (unsafe if not using DB-API)
_PERCENT_FORMAT_RE = re.compile(
    rf"""(?ix)
    (?:query|sql|statement|cmd|command)\s*
    (?:[+\-]?=|=)\s*
    (?P<q>["'])
    [^"']*\b{_SQL_START}\b[^"']*%(?!\(s\))  # % but NOT %(name)s which is parameterized
    [^"']*
    (?P=q)
    \s*%\s*(?!\s*\()                         # % operator applied outside the string
    """,
)

_ALL_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("direct string concatenation", _CONCAT_RE),
    ("f-string interpolation", _FSTRING_RE),
    (".format() interpolation", _FORMAT_RE),
    ("% string formatting", _PERCENT_FORMAT_RE),
]


class SQLInjectionScanner(BaseScanner):
    """Detects SQL queries built by unsafe string operations."""

    def scan(self, file_path: str, content: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = content.splitlines()

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("#", "//", "*", "/*")):
                continue

            for label, pattern in _ALL_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            vulnerability_type="SQL Injection Risk",
                            risk_level="Medium",
                            file_path=file_path,
                            line_number=lineno,
                            code_snippet=line.rstrip(),
                            recommendation=(
                                f"Possible SQL injection via {label}. "
                                "Use parameterized queries (e.g. "
                                'cursor.execute("SELECT … WHERE id=?", (user_id,))) '
                                "or an ORM to separate SQL logic from user data."
                            ),
                            extra={"technique": label},
                        )
                    )
                    break  # one finding per line

        return findings
