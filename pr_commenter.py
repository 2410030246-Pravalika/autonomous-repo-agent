"""
pr_commenter.py
---------------
Bonus feature: post the generated security report as a Markdown comment
on a GitHub pull request.

Usage
-----
    from pr_commenter import PRCommenter

    commenter = PRCommenter(connector)
    commenter.post(pr_number=42, markdown_report=md_text)
"""

from __future__ import annotations

import logging

from github_connector import GitHubConnector

logger = logging.getLogger(__name__)

# Magic tag used to identify and update existing bot comments
_BOT_TAG = "<!-- security-agent-report -->"


class PRCommenter:
    """Posts (or updates) a security report comment on a GitHub PR."""

    def __init__(self, connector: GitHubConnector) -> None:
        self.connector = connector

    # ── Helpers ─────────────────────────────────────────────────────────────────

    def _find_existing_comment(self, pr_number: int) -> int | None:
        """
        Search the PR's existing comments for a previous bot report.
        Returns the comment id if found, otherwise None.
        """
        import requests
        from config import GITHUB_API_BASE, REQUEST_TIMEOUT

        url = (
            f"{GITHUB_API_BASE}/repos/{self.connector.repo}"
            f"/issues/{pr_number}/comments?per_page=100"
        )
        try:
            resp = self.connector.session.get(url, timeout=REQUEST_TIMEOUT)
            resp.raise_for_status()
            for comment in resp.json():
                if _BOT_TAG in comment.get("body", ""):
                    return comment["id"]
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not list PR comments: %s", exc)
        return None

    def _update_comment(self, comment_id: int, body: str) -> None:
        """Patch an existing comment with new content."""
        from config import GITHUB_API_BASE, REQUEST_TIMEOUT

        url = f"{GITHUB_API_BASE}/repos/{self.connector.repo}/issues/comments/{comment_id}"
        resp = self.connector.session.patch(
            url, json={"body": body}, timeout=REQUEST_TIMEOUT
        )
        resp.raise_for_status()
        logger.info("Updated existing security report comment (id %d).", comment_id)

    # ── Public API ──────────────────────────────────────────────────────────────

    def post(self, pr_number: int, markdown_report: str) -> None:
        """
        Post *markdown_report* as a PR comment.

        If a previous report comment from this agent already exists on the PR,
        it is updated in-place rather than creating a duplicate.
        """
        body = f"{_BOT_TAG}\n\n{markdown_report}"

        existing_id = self._find_existing_comment(pr_number)
        if existing_id:
            self._update_comment(existing_id, body)
        else:
            self.connector.post_pr_comment(pr_number, body)
            logger.info("Posted new security report to PR #%d.", pr_number)
