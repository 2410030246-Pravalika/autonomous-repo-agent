#!/usr/bin/env python3
"""
Security scanning backend tool for an Autonomous Repository Agent system.

Features
--------
- Accepts a GitHub repository URL as input
- Clones the repository locally with git
- Scans .py, .js, .java files for:
  - Hardcoded secrets
  - SQL injection risks
  - Dangerous function usage
- Outputs structured JSON
- Can run in CLI mode or HTTP server mode for n8n integrations
- Optional integrations: Bandit, TruffleHog (if installed)

Usage
-----
CLI scan:
  python backend-tools/security_tool.py scan --repo-url https://github.com/org/repo.git

HTTP server:
  python backend-tools/security_tool.py serve --host 0.0.0.0 --port 8080

HTTP request:
  POST /scan
  {
    "repo_url": "https://github.com/org/repo.git",
    "use_bandit": true,
    "use_trufflehog": false
  }
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".java",
    ".properties",
    ".xml",
    ".yml",
    ".yaml",
    ".ini",
    ".cfg",
    ".conf",
}


def _get_file_kind(path: Path) -> str:
    name = path.name.lower()
    if name == ".env" or name.startswith(".env."):
        return ".env"
    return path.suffix.lower()


def _is_supported_file(path: Path) -> bool:
    return _get_file_kind(path) in SUPPORTED_EXTENSIONS or _get_file_kind(path) == ".env"


@dataclass
class Finding:
    vulnerability_type: str
    file: str
    line: int
    code: str
    recommendation: str
    severity: str = "Medium"

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.vulnerability_type,
            "file": self.file,
            "line": self.line,
            "code": self.code,
            "recommendation": self.recommendation,
            "severity": self.severity,
        }


@dataclass
class Rule:
    name: str
    regex: re.Pattern[str]
    recommendation: str
    severity: str


class RepositoryManager:
    @staticmethod
    def normalize_repo_url(repo_url: str) -> str:
        """
        Normalize common GitHub repository URL formats to a cloneable URL.

        Examples:
        - https://github.com/owner/repo
        - https://github.com/owner/repo/
        - https://github.com/owner/repo/tree/main
        -> https://github.com/owner/repo.git
        """
        repo_url = repo_url.strip()
        parsed = urllib.parse.urlparse(repo_url)

        if parsed.scheme in {"http", "https"} and parsed.netloc.lower() == "github.com":
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) >= 2:
                owner, repo = parts[0], parts[1]
                repo = repo.removesuffix(".git")
                return f"https://github.com/{owner}/{repo}.git"

        return repo_url

    @staticmethod
    def clone_repo(repo_url: str) -> tuple[str, str]:
        repo_url = RepositoryManager.normalize_repo_url(repo_url)
        workspace = tempfile.mkdtemp(prefix="security_scan_")
        target_dir = os.path.join(workspace, "repo")

        result = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, target_dir],
            capture_output=True,
            text=True,
            timeout=180,
        )

        if result.returncode != 0:
            shutil.rmtree(workspace, ignore_errors=True)
            raise RuntimeError(
                f"Failed to clone repository: {result.stderr.strip() or result.stdout.strip()}"
            )

        return workspace, target_dir


class RegexSecurityScanner:
    def __init__(self) -> None:
        self.secret_key_regex = re.compile(
            r"""(?ix)
            (?P<key>[A-Za-z0-9_.-]*(?:password|passwd|pwd|api[_-]?key|secret|token)[A-Za-z0-9_.-]*)
            \s*[:=]\s*
            (?P<val>.+)$
            """
        )
        self.quoted_secret_value_regex = re.compile(r"^([\"'])(.+)\1$")
        self.placeholder_regex = re.compile(
            r"(?i)^(?:your[_-]?.*|example|sample|dummy|placeholder|changeme|replace[-_]?me|null|none|test)$"
        )

        self.secret_rules = [
            Rule(
                name="Hardcoded Secret",
                regex=self.secret_key_regex,
                recommendation="Move credentials to environment variables or a secrets manager.",
                severity="High",
            )
        ]

        self.sql_rules = [
            Rule(
                name="SQL Injection Risk",
                regex=re.compile(
                    r"""(?ix)
                    \b(?:query|sql|statement|cmd)\b\s*[:=]\s*
                    ["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)[^"']*["']\s*\+
                    """
                ),
                recommendation="Use parameterized queries / prepared statements instead of string concatenation.",
                severity="Medium",
            ),
            Rule(
                name="SQL Injection Risk",
                regex=re.compile(
                    r"""(?ix)
                    \b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b.*\+.*
                    """
                ),
                recommendation="Avoid dynamic SQL concatenation; pass user input as query parameters.",
                severity="Medium",
            ),
        ]

        self.dangerous_rules = [
            Rule(
                name="Dangerous Function",
                regex=re.compile(r"\beval\s*\("),
                recommendation="Avoid eval(); use safer parsing/dispatch approaches.",
                severity="High",
            ),
            Rule(
                name="Dangerous Function",
                regex=re.compile(r"\bexec\s*\("),
                recommendation="Avoid exec(); refactor to explicit function calls or safe plugin interfaces.",
                severity="High",
            ),
            Rule(
                name="Dangerous Function",
                regex=re.compile(r"\bos\.system\s*\("),
                recommendation="Use subprocess with argument lists and shell=False to reduce command injection risk.",
                severity="High",
            ),
            Rule(
                name="Dangerous Function",
                regex=re.compile(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\("),
                recommendation="Avoid Runtime.exec with user input; validate commands and use safer process APIs.",
                severity="High",
            ),
        ]

    def _extract_secret_literal(self, line: str, ext: str) -> str | None:
        match = self.secret_key_regex.search(line)
        if not match:
            return None

        raw_val = match.group("val").strip()
        if not raw_val:
            return None

        if " #" in raw_val:
            raw_val = raw_val.split(" #", 1)[0].strip()
        if " //" in raw_val:
            raw_val = raw_val.split(" //", 1)[0].strip()

        quoted_match = self.quoted_secret_value_regex.match(raw_val)
        if quoted_match:
            candidate = quoted_match.group(2).strip()
        else:
            if ext in {".py", ".js", ".java"}:
                return None

            candidate = raw_val.strip()
            if candidate.startswith("${") or candidate.startswith("#{"):
                return None
            if any(token in candidate for token in ("(", ")", "+", "{", "}", " ")):
                return None

        if not candidate:
            return None
        if self.placeholder_regex.match(candidate):
            return None

        return candidate

    def scan_file(self, file_path: Path, repo_root: Path) -> list[Finding]:
        findings: list[Finding] = []
        rel_path = str(file_path.relative_to(repo_root))

        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return findings

        lines = content.splitlines()
        ext = _get_file_kind(file_path)

        for line_num, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("#", "//", "/*", "*")):
                continue

            secret_literal = self._extract_secret_literal(line, ext)
            if secret_literal is not None:
                findings.append(
                    Finding(
                        vulnerability_type="Hardcoded Secret",
                        file=rel_path,
                        line=line_num,
                        code=line.strip(),
                        recommendation="Move credentials to environment variables or a secrets manager.",
                        severity="High",
                    )
                )

            for rule in self.sql_rules:
                if rule.regex.search(line):
                    findings.append(
                        Finding(
                            vulnerability_type=rule.name,
                            file=rel_path,
                            line=line_num,
                            code=line.strip(),
                            recommendation=rule.recommendation,
                            severity=rule.severity,
                        )
                    )
                    break

            for rule in self.dangerous_rules:
                if rule.regex.search(line):
                    if ext == ".java" and rule.regex.pattern == r"\bexec\s*\(":
                        continue
                    if ext == ".java" and "Runtime" not in line and "exec(" in line:
                        continue
                    findings.append(
                        Finding(
                            vulnerability_type=rule.name,
                            file=rel_path,
                            line=line_num,
                            code=line.strip(),
                            recommendation=rule.recommendation,
                            severity=rule.severity,
                        )
                    )
                    break

        return findings

    def scan_repo(self, repo_root: Path) -> tuple[list[Finding], int]:
        findings: list[Finding] = []
        scanned_files = 0

        for path in repo_root.rglob("*"):
            if not path.is_file() or not _is_supported_file(path):
                continue
            scanned_files += 1
            findings.extend(self.scan_file(path, repo_root))

        return findings, scanned_files


class OptionalToolScanner:
    @staticmethod
    def run_bandit(repo_root: Path) -> list[Finding]:
        if shutil.which("bandit") is None:
            return []

        result = subprocess.run(
            ["bandit", "-r", str(repo_root), "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=300,
        )

        if result.returncode not in (0, 1):
            return []

        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError:
            return []

        findings: list[Finding] = []
        for item in payload.get("results", []):
            findings.append(
                Finding(
                    vulnerability_type=f"Bandit: {item.get('test_name', 'Issue')}",
                    file=item.get("filename", "unknown"),
                    line=int(item.get("line_number", 0) or 0),
                    code=(item.get("code", "") or "").strip(),
                    recommendation=item.get("issue_text", "Review this issue and apply secure coding practices."),
                    severity=(item.get("issue_severity") or "MEDIUM").capitalize(),
                )
            )
        return findings

    @staticmethod
    def run_trufflehog(repo_root: Path) -> list[Finding]:
        if shutil.which("trufflehog") is None:
            return []

        result = subprocess.run(
            ["trufflehog", "filesystem", str(repo_root), "--json"],
            capture_output=True,
            text=True,
            timeout=300,
        )

        if result.returncode not in (0, 183):
            return []

        findings: list[Finding] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            source_meta = obj.get("SourceMetadata", {})
            data = source_meta.get("Data", {}) if isinstance(source_meta, dict) else {}
            file_name = data.get("Filesystem", {}).get("file", "unknown") if isinstance(data, dict) else "unknown"
            line_num = data.get("Filesystem", {}).get("line", 0) if isinstance(data, dict) else 0

            findings.append(
                Finding(
                    vulnerability_type="Potential Secret (TruffleHog)",
                    file=str(file_name),
                    line=int(line_num or 0),
                    code=obj.get("Raw", "").strip()[:300],
                    recommendation="Rotate/revoke exposed secret and move secrets to secure storage.",
                    severity="High",
                )
            )

        return findings


class SecurityScorer:
    WEIGHTS = {
        "Hardcoded Secret": 15,
        "SQL Injection Risk": 10,
        "Dangerous Function": 8,
    }

    SEVERITY_MULTIPLIER = {
        "High": 1.0,
        "Medium": 0.7,
        "Low": 0.4,
    }

    @classmethod
    def compute(cls, findings: list[Finding]) -> int:
        score = 100.0
        for finding in findings:
            base = cls.WEIGHTS.get(finding.vulnerability_type, 6)
            mult = cls.SEVERITY_MULTIPLIER.get(finding.severity, 0.7)
            score -= base * mult
        return max(0, min(100, int(round(score))))


class SecurityTool:
    def __init__(self) -> None:
        self.regex_scanner = RegexSecurityScanner()

    def scan_repository_url(
        self,
        repo_url: str,
        use_bandit: bool = False,
        use_trufflehog: bool = False,
    ) -> dict[str, Any]:
        if not repo_url:
            raise ValueError("repo_url is required")

        workspace = None
        findings: list[Finding] = []
        scanned_files = 0

        try:
            workspace, repo_path = RepositoryManager.clone_repo(repo_url)
            repo_root = Path(repo_path)

            regex_findings, scanned_files = self.regex_scanner.scan_repo(repo_root)
            findings.extend(regex_findings)

            if use_bandit:
                findings.extend(OptionalToolScanner.run_bandit(repo_root))
            if use_trufflehog:
                findings.extend(OptionalToolScanner.run_trufflehog(repo_root))

            score = SecurityScorer.compute(findings)

            return {
                "security_score": score,
                "issues": [f.to_dict() for f in findings],
                "summary": {
                    "repo_url": repo_url,
                    "scanned_files": scanned_files,
                    "issue_count": len(findings),
                    "used_bandit": use_bandit,
                    "used_trufflehog": use_trufflehog,
                },
            }
        finally:
            if workspace:
                shutil.rmtree(workspace, ignore_errors=True)


class SecurityHTTPHandler(BaseHTTPRequestHandler):
    tool = SecurityTool()

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/health":
            self._send_json({"status": "ok"})
            return

        if parsed.path == "/scan":
            params = urllib.parse.parse_qs(parsed.query)
            repo_url = (params.get("repo_url") or [""])[0]
            use_bandit = ((params.get("use_bandit") or ["false"])[0].lower() == "true")
            use_trufflehog = ((params.get("use_trufflehog") or ["false"])[0].lower() == "true")
            try:
                result = self.tool.scan_repository_url(
                    repo_url=repo_url,
                    use_bandit=use_bandit,
                    use_trufflehog=use_trufflehog,
                )
                self._send_json(result)
            except Exception as exc:  # noqa: BLE001
                self._send_json({"error": str(exc)}, status=400)
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/scan":
            self._send_json({"error": "Not found"}, status=404)
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"

        try:
            payload = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON body"}, status=400)
            return

        repo_url = payload.get("repo_url", "")
        use_bandit = bool(payload.get("use_bandit", False))
        use_trufflehog = bool(payload.get("use_trufflehog", False))

        try:
            result = self.tool.scan_repository_url(
                repo_url=repo_url,
                use_bandit=use_bandit,
                use_trufflehog=use_trufflehog,
            )
            self._send_json(result)
        except Exception as exc:  # noqa: BLE001
            self._send_json({"error": str(exc)}, status=400)


def run_cli_scan(args: argparse.Namespace) -> int:
    tool = SecurityTool()
    try:
        result = tool.scan_repository_url(
            repo_url=args.repo_url,
            use_bandit=args.use_bandit,
            use_trufflehog=args.use_trufflehog,
        )
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"error": str(exc)}))
        return 1


def run_http_server(args: argparse.Namespace) -> int:
    server = ThreadingHTTPServer((args.host, args.port), SecurityHTTPHandler)
    print(f"Security tool HTTP server listening on http://{args.host}:{args.port}")
    print("Endpoints: GET /health, GET|POST /scan")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Backend security scanning tool")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("--repo-url", required=True, help="Git repository URL to scan")
    scan_parser.add_argument("--use-bandit", action="store_true", help="Enable Bandit if available")
    scan_parser.add_argument("--use-trufflehog", action="store_true", help="Enable TruffleHog if available")

    serve_parser = subparsers.add_parser("serve", help="Run HTTP server for n8n")
    serve_parser.add_argument("--host", default="0.0.0.0", help="Host to bind")
    serve_parser.add_argument("--port", default=8080, type=int, help="Port to bind")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "scan":
        return run_cli_scan(args)
    if args.command == "serve":
        return run_http_server(args)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
