#!/usr/bin/env python3
"""Sovereign Sentinel AI — a small, dependency-free static security scanner.

The scanner combines two kinds of checks:

* Pattern rules loaded from ``rules.json`` (regular expressions matched
  line-by-line, scoped by file extension), and
* AST-based checks for Python source, which avoid the false positives that
  plain text matching produces for calls such as ``eval()`` appearing in
  comments or string literals.

It is a lightweight SAST tool for learning, CI gating, and first-pass code
review. It is not a replacement for a full data-flow analyser: it does not
track taint across functions or files. See the README for the honest scope.

Usage:
    python3 scanner_engine.py [PATH] [--format text|json|html|sarif]
                              [--output FILE] [--fail-on SEVERITY]
                              [--rules RULES.json] [--exclude GLOB ...]

Exit codes:
    0  no finding at or above the ``--fail-on`` severity (default: high)
    1  at least one finding at or above the ``--fail-on`` severity
    2  usage error (missing path, unreadable/invalid rules file, ...)
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import hashlib
import html
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional, Sequence

__version__ = "1.1.0"
TOOL_NAME = "Sovereign Sentinel AI"
TOOL_URI = "https://github.com/Alaaaa88/sovereign-sentinel-ai"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}

DEFAULT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".c", ".h", ".cpp", ".hpp", ".cc",
    ".java", ".php", ".rb", ".go",
}
SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "env",
    "node_modules", "build", "dist", ".tox", ".mypy_cache", ".pytest_cache",
}
MAX_FILE_BYTES = 2_000_000
SUPPRESS_MARKER = "sentinel: ignore"


@dataclass(frozen=True)
class Rule:
    """A single pattern rule from rules.json."""

    id: str
    title: str
    pattern: str
    severity: str
    cwe: str
    message: str
    remediation: str
    extensions: tuple = ()  # empty = applies to every scanned extension

    def compiled(self) -> re.Pattern:
        return re.compile(self.pattern)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    file: str
    line: int
    column: int
    snippet: str
    message: str
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file}|{self.line}|{self.snippet}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0

    def counts_by_severity(self) -> dict:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


class ScannerError(Exception):
    """Raised for user-facing errors (bad path, bad rules file)."""


# --------------------------------------------------------------------------
# Rule loading
# --------------------------------------------------------------------------

def _normalise_severity(value: str, rule_id: str) -> str:
    severity = str(value).strip().lower()
    if severity not in SEVERITY_ORDER:
        raise ScannerError(
            f"Rule {rule_id!r} has unknown severity {value!r}; "
            f"expected one of {sorted(SEVERITY_ORDER)}."
        )
    return severity


def load_rules(rules_path: Optional[Path] = None) -> list:
    """Load pattern rules from JSON.

    Accepts the current schema (``id``/``title``/``pattern`` as a regex/
    ``extensions``) and the original schema (``pattern`` as a literal string
    with ``"pattern_type": "literal"``, ``description``/``recommendation``)
    so older rules files keep working.
    """
    if rules_path is None:
        rules_path = Path(__file__).resolve().parent / "rules.json"
    try:
        raw = json.loads(Path(rules_path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ScannerError(f"Rules file not found: {rules_path}")
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Rules file is not valid JSON ({rules_path}): {exc}")

    entries = raw.get("rules") if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise ScannerError(f"Rules file {rules_path} must contain a 'rules' list.")

    rules = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or "pattern" not in entry:
            raise ScannerError(f"Rule #{index} in {rules_path} is missing 'pattern'.")
        rule_id = str(entry.get("id") or f"rule-{index + 1}")
        pattern = str(entry["pattern"])
        if entry.get("pattern_type", "regex") == "literal":
            pattern = re.escape(pattern)
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ScannerError(f"Rule {rule_id!r} has an invalid regex: {exc}")
        extensions = tuple(
            ext if ext.startswith(".") else f".{ext}"
            for ext in entry.get("extensions", [])
        )
        rules.append(
            Rule(
                id=rule_id,
                title=str(entry.get("title") or entry.get("description") or rule_id),
                pattern=pattern,
                severity=_normalise_severity(entry.get("severity", "medium"), rule_id),
                cwe=str(entry.get("cwe", "")),
                message=str(entry.get("message") or entry.get("description") or ""),
                remediation=str(
                    entry.get("remediation") or entry.get("recommendation") or ""
                ),
                extensions=extensions,
            )
        )
    return rules


# --------------------------------------------------------------------------
# File discovery
# --------------------------------------------------------------------------

def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return b"\x00" in handle.read(8192)
    except OSError:
        return True


def iter_files(target: Path, excludes: Sequence[str]) -> Iterable[Path]:
    """Yield scannable files under *target* (or *target* itself)."""
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(root) / name
            if path.suffix.lower() not in DEFAULT_EXTENSIONS:
                continue
            rel = path.relative_to(target).as_posix()
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat)
                   for pat in excludes):
                continue
            if path.is_symlink():
                continue
            yield path


def _display_path(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def _suppressed(line: str, rule_id: str) -> bool:
    """True if the line carries `sentinel: ignore` (optionally + rule id)."""
    idx = line.lower().find(SUPPRESS_MARKER)
    if idx == -1:
        return False
    rest = line[idx + len(SUPPRESS_MARKER):].strip(" :")
    return not rest or rule_id.lower() in rest.lower().split()


def _clean_snippet(line: str, limit: int = 160) -> str:
    snippet = line.strip()
    return snippet if len(snippet) <= limit else snippet[: limit - 1] + "…"


_SECRET_NAME = re.compile(
    r"(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)",
    re.IGNORECASE,
)


def _mask_secret(snippet: str) -> str:
    return re.sub(r"(['\"])(?:(?!\1).){4,}?\1", r"\1***\1", snippet, count=1)


def scan_text_patterns(display: str, text: str, suffix: str, rules: Sequence[Rule]):
    findings = []
    applicable = [
        (rule, rule.compiled())
        for rule in rules
        if not rule.extensions or suffix in rule.extensions
    ]
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule, regex in applicable:
            match = regex.search(line)
            if not match or _suppressed(line, rule.id):
                continue
            snippet = _clean_snippet(line)
            if _SECRET_NAME.search(snippet):
                snippet = _mask_secret(snippet)
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    file=display,
                    line=lineno,
                    column=match.start() + 1,
                    snippet=snippet,
                    message=rule.message,
                    remediation=rule.remediation,
                )
            )
    return findings


# --- Python AST checks -----------------------------------------------------

_PY_RULES = {
    "py-eval": ("Use of eval()", "high", "CWE-95",
                "eval() executes arbitrary code from its argument.",
                "Avoid eval(); parse data with ast.literal_eval() or a real parser."),
    "py-exec": ("Use of exec()", "high", "CWE-95",
                "exec() executes arbitrary code from its argument.",
                "Avoid exec() on any input that is not fully trusted and static."),
    "py-os-system": ("Shell command via os.system()", "high", "CWE-78",
                     "os.system() runs a shell command; unsanitised input enables command injection.",
                     "Use subprocess.run([...], shell=False) with an argument list."),
    "py-shell-true": ("subprocess with shell=True", "high", "CWE-78",
                      "shell=True passes the command through a shell, enabling command injection.",
                      "Pass an argument list with shell=False (the default)."),
    "py-pickle": ("Unsafe deserialisation with pickle", "high", "CWE-502",
                  "pickle.loads() on untrusted data allows arbitrary code execution.",
                  "Use a data-only format such as JSON, or sign pickle payloads."),
    "py-yaml-load": ("Unsafe yaml.load()", "high", "CWE-502",
                     "yaml.load() without SafeLoader can construct arbitrary Python objects.",
                     "Use yaml.safe_load()."),
    "py-weak-hash": ("Weak hash algorithm", "medium", "CWE-327",
                     "MD5/SHA-1 are broken for security purposes.",
                     "Use hashlib.sha256() or stronger; use a password KDF for passwords."),
    "py-hardcoded-secret": ("Hardcoded secret", "high", "CWE-798",
                            "A credential appears to be hardcoded in source code.",
                            "Load secrets from environment variables or a secret manager."),
}


def _py_finding(rule_id, display, node, lines):
    title, severity, cwe, message, remediation = _PY_RULES[rule_id]
    line_text = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
    if _suppressed(line_text, rule_id):
        return None
    snippet = _clean_snippet(line_text)
    if rule_id == "py-hardcoded-secret":
        snippet = _mask_secret(snippet)
    return Finding(
        rule_id=rule_id, title=title, severity=severity, cwe=cwe,
        file=display, line=node.lineno, column=node.col_offset + 1,
        snippet=snippet, message=message, remediation=remediation,
    )


def scan_python_ast(display: str, text: str):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []  # pattern rules still ran; a parse error is not a finding
    lines = text.splitlines()
    findings = []

    def add(rule_id, node):
        finding = _py_finding(rule_id, display, node, lines)
        if finding:
            findings.append(finding)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "eval":
                add("py-eval", node)
            elif isinstance(func, ast.Name) and func.id == "exec":
                add("py-exec", node)
            elif isinstance(func, ast.Attribute):
                owner = func.value.id if isinstance(func.value, ast.Name) else ""
                if owner == "os" and func.attr in {"system", "popen"}:
                    add("py-os-system", node)
                elif owner == "pickle" and func.attr in {"load", "loads"}:
                    add("py-pickle", node)
                elif owner == "yaml" and func.attr == "load":
                    loader = next(
                        (kw.value for kw in node.keywords if kw.arg == "Loader"), None
                    )
                    loader_name = getattr(loader, "attr", "") or getattr(loader, "id", "")
                    if "Safe" not in loader_name:
                        add("py-yaml-load", node)
                elif owner == "hashlib" and func.attr in {"md5", "sha1"}:
                    add("py-weak-hash", node)
                elif owner == "subprocess" and func.attr in {
                    "run", "call", "Popen", "check_output", "check_call",
                }:
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                                and kw.value.value is True:
                            add("py-shell-true", node)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str) and len(node.value.value) >= 4:
            for target in node.targets:
                name = getattr(target, "id", "") or getattr(target, "attr", "")
                if name and _SECRET_NAME.search(name):
                    add("py-hardcoded-secret", node)
                    break
    return findings


# --------------------------------------------------------------------------
# Top-level scan
# --------------------------------------------------------------------------

def scan(target, rules: Optional[Sequence[Rule]] = None,
         excludes: Sequence[str] = ()) -> ScanResult:
    """Scan a file or directory and return a ScanResult."""
    target = Path(target)
    if not target.exists():
        raise ScannerError(f"Path does not exist: {target}")
    if rules is None:
        rules = load_rules()
    base = target if target.is_dir() else target.parent
    result = ScanResult()
    for path in iter_files(target, excludes):
        try:
            if path.stat().st_size > MAX_FILE_BYTES or _is_binary(path):
                result.files_skipped += 1
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        display = _display_path(path, base)
        suffix = path.suffix.lower()
        # Python files also get precise AST checks. The generic eval/system
        # regexes are scoped to non-Python extensions in rules.json so
        # nothing is double-reported.
        result.findings.extend(scan_text_patterns(display, text, suffix, rules))
        if suffix == ".py":
            result.findings.extend(scan_python_ast(display, text))
    result.findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id)
    )
    return result


# --------------------------------------------------------------------------
# Report renderers
# --------------------------------------------------------------------------

def render_text(result: ScanResult) -> str:
    counts = result.counts_by_severity()
    lines = [
        f"Scan complete. Scanned {result.files_scanned} file(s), "
        f"found {len(result.findings)} issue(s) "
        f"({counts['critical']} critical, {counts['high']} high, "
        f"{counts['medium']} medium, {counts['low']} low)."
    ]
    for f in result.findings:
        lines.append(
            f"- [{f.severity.upper()}] {f.file}:{f.line} {f.title} "
            f"({f.cwe or f.rule_id}) — {f.message}"
        )
    return "\n".join(lines) + "\n"


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": TOOL_NAME,
        "version": __version__,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "summary": result.counts_by_severity(),
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _sarif_rule(rule_id, title, severity, cwe, message, remediation):
    return {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9]", "", title.title()) or rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": message or title},
        "help": {"text": remediation or message or title},
        "defaultConfiguration": {"level": SARIF_LEVEL[severity]},
        "properties": {"tags": ["security", cwe.lower()] if cwe else ["security"]},
    }


def render_sarif(result: ScanResult, rules: Sequence[Rule]) -> str:
    """Render SARIF 2.1.0, suitable for GitHub code scanning upload."""
    rule_meta = {
        r.id: _sarif_rule(r.id, r.title, r.severity, r.cwe, r.message, r.remediation)
        for r in rules
    }
    for rule_id, (title, severity, cwe, message, remediation) in _PY_RULES.items():
        rule_meta.setdefault(
            rule_id, _sarif_rule(rule_id, title, severity, cwe, message, remediation)
        )
    used = {f.rule_id for f in result.findings}
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "version": __version__,
                "informationUri": TOOL_URI,
                "rules": [rule_meta[r] for r in sorted(used) if r in rule_meta],
            }},
            "results": [
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL[f.severity],
                    "message": {"text": f"{f.title}: {f.message}"},
                    "partialFingerprints": {"sentinelFingerprint": f.fingerprint},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {
                                "startLine": f.line,
                                "startColumn": f.column,
                                "snippet": {"text": f.snippet},
                            },
                        }
                    }],
                }
                for f in result.findings
            ],
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def render_html(result: ScanResult) -> str:
    counts = result.counts_by_severity()
    rows = "\n".join(
        "<tr>"
        f"<td><span class=\"severity {html.escape(f.severity)}\">"
        f"{html.escape(f.severity.upper())}</span></td>"
        f"<td><code>{html.escape(f.file)}:{f.line}</code></td>"
        f"<td>{html.escape(f.title)}<br><small>{html.escape(f.cwe)}</small></td>"
        f"<td>{html.escape(f.message)}<br><code>{html.escape(f.snippet)}</code></td>"
        f"<td>{html.escape(f.remediation)}</td>"
        "</tr>"
        for f in result.findings
    ) or '<tr><td colspan="5">No findings.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{TOOL_NAME} — Security Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; background:#f4f6f9; color:#1e293b; margin:0; padding:40px; }}
  .container {{ max-width:1000px; margin:auto; background:#fff; padding:30px; border-radius:8px; box-shadow:0 4px 15px rgba(0,0,0,.05); }}
  .metrics {{ display:flex; gap:12px; flex-wrap:wrap; margin:20px 0; }}
  .metric {{ background:#f8fafc; border:1px solid #e2e8f0; border-radius:6px; padding:12px 20px; text-align:center; }}
  .metric b {{ display:block; font-size:22px; }}
  table {{ width:100%; border-collapse:collapse; }}
  th, td {{ padding:10px 12px; text-align:left; border-bottom:1px solid #e2e8f0; vertical-align:top; }}
  .severity {{ font-weight:700; padding:3px 8px; border-radius:4px; font-size:12px; }}
  .critical {{ background:#fee2e2; color:#991b1b; }} .high {{ background:#ffedd5; color:#9a3412; }}
  .medium {{ background:#fef9c3; color:#854d0e; }} .low {{ background:#e0f2fe; color:#075985; }}
  code {{ font-size:12px; word-break:break-all; }}
</style>
</head>
<body>
<div class="container">
  <h1>{TOOL_NAME} — Security Report</h1>
  <div class="metrics">
    <div class="metric"><b>{result.files_scanned}</b>Files scanned</div>
    <div class="metric"><b>{len(result.findings)}</b>Findings</div>
    <div class="metric"><b>{counts['critical']}</b>Critical</div>
    <div class="metric"><b>{counts['high']}</b>High</div>
    <div class="metric"><b>{counts['medium']}</b>Medium</div>
    <div class="metric"><b>{counts['low']}</b>Low</div>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Location</th><th>Issue</th><th>Detail</th><th>Remediation</th></tr></thead>
    <tbody>
{rows}
    </tbody>
  </table>
  <p><small>Generated by {TOOL_NAME} v{__version__}. Pattern/AST-based static analysis — review findings in context; false positives are possible.</small></p>
</div>
</body>
</html>
"""


RENDERERS = {"text": render_text, "json": render_json, "html": render_html}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner_engine.py",
        description="Lightweight SAST scanner: pattern rules + Python AST checks, "
                    "with text/JSON/HTML/SARIF reports.",
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="file or directory to scan (default: current directory)")
    parser.add_argument("--format", choices=["text", "json", "html", "sarif"],
                        default="text", help="report format (default: text)")
    parser.add_argument("--output", "-o", metavar="FILE",
                        help="write the report to FILE instead of stdout")
    parser.add_argument("--fail-on", choices=["none", *SEVERITY_ORDER], default="high",
                        help="exit 1 if a finding at/above this severity exists "
                             "(default: high; 'none' always exits 0)")
    parser.add_argument("--rules", metavar="FILE",
                        help="custom rules.json (default: rules.json next to this script)")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="exclude paths matching GLOB (repeatable)")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rules = load_rules(Path(args.rules) if args.rules else None)
        result = scan(args.path, rules=rules, excludes=args.exclude)
    except ScannerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = (render_sarif(result, rules) if args.format == "sarif"
              else RENDERERS[args.format](result))
    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {args.output} "
              f"({len(result.findings)} finding(s) in {result.files_scanned} file(s)).")
    else:
        sys.stdout.write(report)

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
