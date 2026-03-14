# 🔐 Security Scanning Agent for GitHub Repositories

An **Agentic AI system** that autonomously connects to any GitHub repository,
fetches source code, detects common vulnerabilities, scores the repository's
security health, and optionally posts the full report as a GitHub PR comment.

---

## Features

| Category | What is detected |
|---|---|
| **Hardcoded Secrets** | `password`, `api_key`, `secret`, `token`, `aws_secret`, `private_key`, … |
| **SQL Injection** | String concatenation, f-strings, `.format()` and `%` formatting in SQL |
| **Dangerous Functions** | `eval`, `exec`, `os.system`, `subprocess(shell=True)`, `pickle.loads`, `innerHTML`, `Runtime.exec`, `ObjectInputStream.readObject`, … |

- Supports **Python** (`.py`), **JavaScript** (`.js`), and **Java** (`.java`) files  
- Structured **Security Report** with file, line, snippet, and fix recommendation  
- **Security Health Score** (0–100)  
- **Bonus:** post the Markdown report as a comment on a GitHub Pull Request

---

## Project Structure

```
security-agent-for-git/
├── main.py                          # Agent entry point (GitHub-connected scan)
├── demo.py                          # Offline demo against local sample files
├── config.py                        # Central configuration & env var bindings
├── github_connector.py              # GitHub REST API client
├── report_generator.py              # Text + Markdown report builder
├── security_scorer.py               # 0–100 health score calculator
├── pr_commenter.py                  # Posts/updates PR comment (bonus)
├── scanners/
│   ├── __init__.py
│   ├── base_scanner.py              # Abstract base class (Finding dataclass)
│   ├── secret_scanner.py            # Hardcoded secrets detector
│   ├── sql_injection_scanner.py     # SQL injection detector
│   └── dangerous_functions_scanner.py  # Dangerous function calls detector
├── samples/
│   ├── vulnerable_config.py         # Intentionally vulnerable Python sample
│   ├── vulnerable_app.js            # Intentionally vulnerable JS sample
│   └── VulnerableService.java       # Intentionally vulnerable Java sample
├── requirements.txt
└── .env.example
```

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure environment variables

```bash
cp .env.example .env
# Edit .env and fill in GITHUB_TOKEN and GITHUB_REPO
```

**Required variables:**

| Variable | Description |
|---|---|
| `GITHUB_TOKEN` | Personal Access Token with `repo` read scope |
| `GITHUB_REPO` | Repository in `owner/repo` format |
| `GITHUB_BRANCH` | Branch to scan (default: `main`) |

### 3. Run the offline demo (no GitHub needed)

```bash
python demo.py
```

### 4. Run a live GitHub repository scan

```bash
python main.py
```

### 5. Scan and post the report to a PR

```bash
python main.py --pr 42
```

### 6. CLI options

```
python main.py --help

options:
  --repo   OWNER/REPO    GitHub repository (overrides GITHUB_REPO)
  --branch BRANCH        Branch to scan (overrides GITHUB_BRANCH)
  --pr     PR_NUMBER     Post report as comment on this pull request
```

---

## Example Output

```
=================================================================
           SECURITY ANALYSIS REPORT
           Repository : owner/my-repo
=================================================================

── Hardcoded Secret (3 finding(s)) ───────────────────────────

  [High Risk] Hardcoded Secret
  File           : config.py
  Line           : 12
  Code           : password = "SuperSecret123!"
  Recommendation : Remove the hardcoded password and store it in an
                   environment variable or a secrets manager.

── SQL Injection Risk (2 finding(s)) ─────────────────────────

  [Medium Risk] SQL Injection Risk
  File           : user_service.py
  Line           : 45
  Code           : query = "SELECT * FROM users WHERE id=" + user_id
  Recommendation : Use parameterized queries.

── Dangerous Function (4 finding(s)) ─────────────────────────

  [High Risk] Dangerous Function
  File           : utils.py
  Line           : 88
  Code           : result = eval(user_input)
  Recommendation : Avoid eval(). Use ast.literal_eval() for literals.

=================================================================
  SECURITY HEALTH SCORE
  [████████░░░░░░░░░░░░] 42/100
  Status : Fair
=================================================================
```

---

## Adding New Security Checks

1. Create a new scanner file in `scanners/` that extends `BaseScanner`:

```python
from scanners.base_scanner import BaseScanner, Finding

class MyNewScanner(BaseScanner):
    def scan(self, file_path: str, content: str) -> list[Finding]:
        findings = []
        # ... detection logic ...
        return findings
```

2. Import and add an instance to the `self.scanners` list in `main.py`:

```python
from scanners.my_new_scanner import MyNewScanner

self.scanners = [
    SecretScanner(),
    SQLInjectionScanner(),
    DangerousFunctionsScanner(),
    MyNewScanner(),   # ← add here
]
```

That's it — the rest of the pipeline (scoring, reporting, PR commenting) works automatically.

---

## CI / CD Integration

The agent exits with **code 2** when the security score drops below 30, making it
suitable as a pipeline gate:

```yaml
# .github/workflows/security-scan.yml
- name: Security Scan
  run: python main.py --pr ${{ github.event.pull_request.number }}
  env:
    GITHUB_TOKEN: ${{ secrets.SECURITY_AGENT_TOKEN }}
    GITHUB_REPO: ${{ github.repository }}
    GITHUB_BRANCH: ${{ github.head_ref }}
```

---

## Tech Stack

- **Python 3.10+**
- **GitHub REST API v3** (via `requests`)
- **Regex** for vulnerability pattern matching
- **python-dotenv** for environment variable management
- **colorama** for terminal colours
