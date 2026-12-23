"""Line-pattern scanner used by the experimental FastAPI gateway.

This is a small demo-grade checker for code submitted to the ``/analyze``
endpoint. The maintained scanner is ``scanner_engine.py`` at the repo root;
this module intentionally stays dependency-free and simple.

Note: findings use the ``recommended_fix`` key because that is what the
API response model in ``main.py`` declares. (Previously this module
returned ``fix``, which made FastAPI response validation fail.)
"""

import re

_RULES = [
    {
        "name": "Buffer Overflow",
        "regex": re.compile(r"\b(gets|strcpy|strcat)\s*\("),
        "severity": "Critical",
        "recommended_fix": "Use bounded alternatives such as fgets()/strncpy(), or std::string in C++.",
    },
    {
        "name": "SQL Injection",
        # A SQL keyword alone is not a finding; require string building
        # (concatenation or formatting) on the same line.
        "regex": re.compile(
            r"(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b.*(\+|%|\.format\(|f[\"'])"
        ),
        "severity": "High",
        "recommended_fix": "Use parameterised queries / prepared statements instead of building SQL strings.",
    },
    {
        "name": "Hardcoded Secret",
        "regex": re.compile(
            r"(?i)\b(password|passwd|api[_-]?key|secret)\b\s*[:=]\s*[\"'][^\"']{4,}[\"']"
        ),
        "severity": "High",
        "recommended_fix": "Load secrets from environment variables or a secret manager.",
    },
    {
        "name": "Command Injection",
        "regex": re.compile(r"\b(os\.system|eval|exec)\s*\("),
        "severity": "High",
        "recommended_fix": "Avoid shell/code execution of untrusted input; use subprocess with an argument list.",
    },
]


class SecurityScanner:
    """Scan a source-code string line by line and return finding dicts."""

    def __init__(self, rules=None):
        self.rules = rules if rules is not None else _RULES

    def analyze(self, source_code: str):
        findings = []
        for i, line in enumerate(source_code.splitlines(), 1):
            for rule in self.rules:
                if rule["regex"].search(line):
                    findings.append({
                        "issue": rule["name"],
                        "severity": rule["severity"],
                        "line": i,
                        "explanation": f"{rule['name']} pattern detected on line {i}.",
                        "recommended_fix": rule["recommended_fix"],
                    })
        return findings
