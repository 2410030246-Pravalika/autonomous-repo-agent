"""
github_connector.py
-------------------
Handles all communication with the GitHub REST API:
  - Fetching the recursive file tree for a branch
  - Downloading raw file contents
  - Posting a comment on a pull request (bonus feature)
"""

from __future__ import annotations

import base64
import logging
from typing import Generator

import requests

from config import (
    GITHUB_API_BASE,
    GITHUB_BRANCH,
    GITHUB_TOKEN,
    GITHUB_REPO,
    REQUEST_TIMEOUT,
    SUPPORTED_EXTENSIONS,
)

logger = logging.getLogger(__name__)


class GitHubConnector:
    """Thin wrapper around the GitHub REST API v3."""

    def __init__(self, repo: str = GITHUB_REPO, token: str = GITHUB_TOKEN) -> None:
        if not repo:
            raise ValueError(
                "GitHub repository not specified. "
                "Set GITHUB_REPO env variable or pass it explicitly."
            )
        if not token:
            raise ValueError(
                "GitHub token not specified. "
                "Set GITHUB_TOKEN env variable or pass it explicitly."
            )
        self.repo = repo
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
        )

    # ── Internal helpers ────────────────────────────────────────────────────────

    def _get(self, url: str, **kwargs) -> requests.Response:
        """Perform a GET request with error handling."""
        response = self.session.get(url, timeout=REQUEST_TIMEOUT, **kwargs)
        response.raise_for_status()
        return response

    # ── Public API ──────────────────────────────────────────────────────────────

    def get_file_tree(self, branch: str = GITHUB_BRANCH) -> list[dict]:
        """
        Return the full recursive file tree for *branch*.

        Only blobs (files) matching SUPPORTED_EXTENSIONS are returned.
        """
        url = f"{GITHUB_API_BASE}/repos/{self.repo}/git/trees/{branch}?recursive=1"
        data = self._get(url).json()

        if data.get("truncated"):
            logger.warning(
                "Repository tree was truncated by GitHub. "
                "Very large repositories may have incomplete results."
            )

        files = [
            item
            for item in data.get("tree", [])
            if item.get("type") == "blob"
            and any(item["path"].endswith(ext) for ext in SUPPORTED_EXTENSIONS)
        ]
        logger.info("Found %d scannable source file(s) in '%s'.", len(files), self.repo)
        return files

    def get_file_content(self, file_path: str, branch: str = GITHUB_BRANCH) -> str:
        """
        Download and decode the content of a single file.

        Returns the decoded UTF-8 string, or an empty string on error.
        """
        url = f"{GITHUB_API_BASE}/repos/{self.repo}/contents/{file_path}?ref={branch}"
        try:
            data = self._get(url).json()
            encoded = data.get("content", "")
            # GitHub returns base-64 encoded content
            return base64.b64decode(encoded).decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not fetch '%s': %s", file_path, exc)
            return ""

    def iter_source_files(
        self, branch: str = GITHUB_BRANCH
    ) -> Generator[tuple[str, str], None, None]:
        """
        Yield (file_path, content) for every scannable file in the repository.
        """
        for item in self.get_file_tree(branch):
            path = item["path"]
            content = self.get_file_content(path, branch)
            if content:
                yield path, content

    def post_pr_comment(self, pr_number: int, body: str) -> dict:
        """
        Post *body* as a comment on pull request *pr_number*.

        Returns the JSON response from GitHub.
        """
        url = f"{GITHUB_API_BASE}/repos/{self.repo}/issues/{pr_number}/comments"
        response = self.session.post(
            url, json={"body": body}, timeout=REQUEST_TIMEOUT
        )
        response.raise_for_status()
        logger.info("Posted security report to PR #%d.", pr_number)
        return response.json()
