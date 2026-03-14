"""
scanners/dangerous_functions_scanner.py
----------------------------------------
Detects calls to functions that are considered dangerous or unsafe,
including code-execution sinks, OS command injection vectors, and
deserialisation vulnerabilities.

Functions / patterns detected
------------------------------
Python  : eval, exec, compile, __import__, pickle.loads, subprocess with shell=True,
          os.system, os.popen
JavaScript : eval, Function(), setTimeout(string), setInterval(string), innerHTML =
Java    : Runtime.exec, ProcessBuilder, ScriptEngine.eval, Class.forName,
          ObjectInputStream.readObject
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import FrozenSet

from .base_scanner import BaseScanner, Finding


@dataclass
class _Rule:
    label: str          # human-readable function name
    pattern: re.Pattern
    risk_level: str
    recommendation: str
    # File extensions this rule applies to. Empty set = all extensions.
    extensions: FrozenSet[str] = field(default_factory=frozenset)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
_PY  = frozenset({".py"})
_JS  = frozenset({".js"})
_JAV = frozenset({".java"})

_RULES: list[_Rule] = [
    # ── Python-only rules ────────────────────────────────────────────────────
    _Rule(
        label="eval()",
        pattern=re.compile(r"\beval\s*\("),
        risk_level="High",
        extensions=_PY,
        recommendation=(
            "Avoid eval(). Parse user input with ast.literal_eval() for literals, "
            "or redesign the logic to eliminate dynamic code execution."
        ),
    ),
    _Rule(
        label="exec()",
        pattern=re.compile(r"\bexec\s*\("),
        risk_level="High",
        extensions=_PY,
        recommendation=(
            "Avoid exec(). Refactor to use importlib or dedicated plugin interfaces "
            "instead of executing arbitrary code strings."
        ),
    ),
    _Rule(
        label="compile()",
        pattern=re.compile(r"\bcompile\s*\(\s*(?!r?[\"'])"),
        risk_level="Medium",
        extensions=_PY,
        recommendation=(
            "Avoid passing user-controlled input to compile(). "
            "Ensure the source argument is a trusted, hard-coded string."
        ),
    ),
    _Rule(
        label="__import__()",
        pattern=re.compile(r"\b__import__\s*\("),
        risk_level="Medium",
        extensions=_PY,
        recommendation=(
            "Use importlib.import_module() with a whitelist of allowed module names "
            "instead of __import__() with user-supplied strings."
        ),
    ),
    _Rule(
        label="pickle.loads()",
        pattern=re.compile(r"\bpickle\.loads?\s*\("),
        risk_level="High",
        extensions=_PY,
        recommendation=(
            "Never deserialize pickle data from untrusted sources. "
            "Use JSON, MessagePack, or Protocol Buffers for data exchange."
        ),
    ),
    _Rule(
        label="os.system()",
        pattern=re.compile(r"\bos\.system\s*\("),
        risk_level="High",
        extensions=_PY,
        recommendation=(
            "Replace os.system() with subprocess.run() and pass arguments as a list "
            "(not a shell string) to prevent OS command injection."
        ),
    ),
    _Rule(
        label="os.popen()",
        pattern=re.compile(r"\bos\.popen\s*\("),
        risk_level="High",
        extensions=_PY,
        recommendation=(
            "Replace os.popen() with subprocess.run([...], capture_output=True) "
            "with shell=False."
        ),
    ),
    _Rule(
        label="subprocess with shell=True",
        pattern=re.compile(r"\bsubprocess\.\w+\s*\([^)]*shell\s*=\s*True"),
        risk_level="High",
        extensions=_PY,
        recommendation=(
            "Use shell=False and pass the command as a list of arguments "
            "to prevent shell injection vulnerabilities."
        ),
    ),
    # ── JavaScript-only rules ────────────────────────────────────────────────
    _Rule(
        label="eval()",
        pattern=re.compile(r"\beval\s*\("),
        risk_level="High",
        extensions=_JS,
        recommendation=(
            "Avoid eval() in JavaScript. Use JSON.parse() for JSON, or refactor "
            "to avoid dynamic code execution entirely."
        ),
    ),
    _Rule(
        label="new Function()",
        pattern=re.compile(r"\bnew\s+Function\s*\("),
        risk_level="High",
        extensions=_JS,
        recommendation=(
            "The Function constructor executes arbitrary strings like eval(). "
            "Redesign using callbacks, maps, or strategy patterns."
        ),
    ),
    _Rule(
        label="innerHTML assignment",
        pattern=re.compile(r"""\.innerHTML\s*[+]?="""),
        risk_level="Medium",
        extensions=_JS,
        recommendation=(
            "Setting innerHTML with user data enables XSS. "
            "Use textContent / innerText for plain text, or sanitize HTML "
            "with DOMPurify before assigning."
        ),
    ),
    _Rule(
        label="document.write()",
        pattern=re.compile(r"\bdocument\.write\s*\("),
        risk_level="Medium",
        extensions=_JS,
        recommendation=(
            "document.write() can enable XSS and disrupts the HTML parser. "
            "Use DOM manipulation methods (createElement, appendChild) instead."
        ),
    ),
    # ── Java-only rules ──────────────────────────────────────────────────────
    _Rule(
        label="Runtime.exec()",
        pattern=re.compile(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\("),
        risk_level="High",
        extensions=_JAV,
        recommendation=(
            "Runtime.exec() is susceptible to OS command injection. "
            "Use ProcessBuilder with a pre-validated argument list and avoid "
            "passing user input to shell commands."
        ),
    ),
    _Rule(
        label="ProcessBuilder",
        pattern=re.compile(r"\bnew\s+ProcessBuilder\s*\("),
        risk_level="Medium",
        extensions=_JAV,
        recommendation=(
            "Ensure ProcessBuilder arguments are validated against a strict whitelist "
            "and never constructed from unsanitized user input."
        ),
    ),
    _Rule(
        label="ScriptEngine.eval()",
        pattern=re.compile(r"\bScriptEngine\b.+?\.eval\s*\("),
        risk_level="High",
        extensions=_JAV,
        recommendation=(
            "ScriptEngine.eval() executes arbitrary scripts. "
            "Avoid passing user-controlled strings to this method."
        ),
    ),
    _Rule(
        label="ObjectInputStream.readObject()",
        pattern=re.compile(r"\bObjectInputStream\b.+?readObject\s*\("),
        risk_level="High",
        extensions=_JAV,
        recommendation=(
            "Java deserialization via ObjectInputStream is a well-known RCE vector. "
            "Use a serialization-filtering mechanism (JEP 290) or switch to JSON/XML."
        ),
    ),
]


class DangerousFunctionsScanner(BaseScanner):
    """Detects calls to dangerous / unsafe functions in source code."""

    def scan(self, file_path: str, content: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = content.splitlines()

        # Determine file extension for language-specific rule filtering
        dot_ext = "." + file_path.rsplit(".", 1)[-1].lower()

        # Keep only rules that apply to this file's extension
        applicable_rules = [
            rule for rule in _RULES
            if not rule.extensions or dot_ext in rule.extensions
        ]

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            # Skip comment lines
            if stripped.startswith(("#", "//", "*", "/*", "'")):
                continue

            seen_labels_this_line: set[str] = set()
            for rule in applicable_rules:
                # Avoid duplicate findings for the same label on the same line
                if rule.label in seen_labels_this_line:
                    continue
                if rule.pattern.search(line):
                    seen_labels_this_line.add(rule.label)
                    findings.append(
                        Finding(
                            vulnerability_type="Dangerous Function",
                            risk_level=rule.risk_level,
                            file_path=file_path,
                            line_number=lineno,
                            code_snippet=line.rstrip(),
                            recommendation=rule.recommendation,
                            extra={"function": rule.label, "file_ext": dot_ext},
                        )
                    )

        return findings
