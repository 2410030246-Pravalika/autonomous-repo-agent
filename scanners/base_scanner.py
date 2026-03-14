"""
scanners/base_scanner.py
------------------------
Abstract base class that every scanner must implement.
This makes it trivial to plug in new security checks later.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class Finding:
    """A single security finding produced by a scanner."""

    vulnerability_type: str          # e.g. "Hardcoded Secret"
    risk_level: str                  # "High" | "Medium" | "Low"
    file_path: str
    line_number: int
    code_snippet: str
    recommendation: str
    extra: dict = field(default_factory=dict)   # scanner-specific metadata

    def __str__(self) -> str:
        return (
            f"[{self.risk_level} Risk] {self.vulnerability_type}\n"
            f"  File        : {self.file_path}\n"
            f"  Line        : {self.line_number}\n"
            f"  Code        : {self.code_snippet.strip()}\n"
            f"  Fix         : {self.recommendation}"
        )


class BaseScanner(ABC):
    """All scanners extend this class."""

    @abstractmethod
    def scan(self, file_path: str, content: str) -> list[Finding]:
        """
        Scan *content* (the full source of *file_path*) and return
        a list of Finding objects.  Return an empty list if nothing found.
        """
