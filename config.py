"""
config.py
---------
Central configuration for the Security Scanning Agent.
All tuneable constants and environment variable bindings live here.
"""

import os
from dotenv import load_dotenv

load_dotenv()

# ── GitHub credentials / target ────────────────────────────────────────────────
GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "")
GITHUB_REPO: str = os.getenv("GITHUB_REPO", "")          # e.g. "owner/repo-name"
GITHUB_BRANCH: str = os.getenv("GITHUB_BRANCH", "main")

# ── Supported file extensions ──────────────────────────────────────────────────
SUPPORTED_EXTENSIONS: tuple[str, ...] = (".py", ".js", ".java")

# ── GitHub API base URL ────────────────────────────────────────────────────────
GITHUB_API_BASE: str = "https://api.github.com"

# ── Scoring weights (deducted per finding) ────────────────────────────────────
SCORE_DEDUCTIONS: dict[str, int] = {
    "Hardcoded Secret": 15,
    "SQL Injection Risk": 10,
    "Dangerous Function": 8,
}

# ── Request timeout (seconds) ─────────────────────────────────────────────────
REQUEST_TIMEOUT: int = 30
