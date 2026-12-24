"""Experimental intra-procedural taint tracking for Python source.

Scope, stated plainly: this tracks taint inside one scope at a time
(module level or a single function body). A variable becomes tainted when
it is assigned from a known source (``input()``, ``sys.argv``,
``os.environ``/``os.getenv``, or a ``request.*`` attribute) or from an
expression that references a tainted variable. A finding is reported when
a tainted value reaches a known sink (``eval``/``exec``, ``os.system``,
``subprocess.*``, ``pickle.loads``...).

It does not follow taint across function calls, through containers, or
through attributes, and it does not model sanitisers. It is a learning
prototype for the gateway, not part of the maintained scanner
(``scanner_engine.py``), whose README limitations still apply.
"""

import ast

SOURCES = {"input", "os.getenv"}
SOURCE_ATTRIBUTES = {"sys.argv", "os.environ"}
# Attribute access on anything called "request" is treated as user input,
# matching the common Flask/FastAPI handler shape.
SINK_CALLS = {
    "eval": "CWE-95",
    "exec": "CWE-95",
    "os.system": "CWE-78",
    "os.popen": "CWE-78",
    "subprocess.call": "CWE-78",
    "subprocess.run": "CWE-78",
    "subprocess.Popen": "CWE-78",
    "pickle.loads": "CWE-502",
    "pickle.load": "CWE-502",
}


def _dotted_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _names_in(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_source(node):
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and _dotted_name(child.func) in SOURCES:
            return True
        if isinstance(child, ast.Attribute):
            dotted = _dotted_name(child)
            if dotted in SOURCE_ATTRIBUTES:
                return True
            if dotted and dotted.split(".")[0] == "request":
                return True
    return False


class TaintTracker:
    """Report source-to-sink flows within each scope of a module."""

    def analyze(self, source_code: str) -> list:
        try:
            tree = ast.parse(source_code)
        except SyntaxError:
            return []
        findings = []
        self._scan_scope(tree.body, set(), findings)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._scan_scope(node.body, set(), findings)
        return findings

    def _scan_scope(self, statements, tainted, findings):
        for stmt in statements:
            # Nested function bodies are separate scopes, handled by caller.
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for child in ast.walk(stmt):
                if isinstance(child, ast.Call):
                    name = _dotted_name(child.func)
                    if name in SINK_CALLS:
                        hit = sorted(
                            n for arg in child.args for n in _names_in(arg) if n in tainted
                        )
                        if hit:
                            findings.append(
                                {
                                    "sink": name,
                                    "line": child.lineno,
                                    "cwe": SINK_CALLS[name],
                                    "tainted_variables": hit,
                                }
                            )
            if isinstance(stmt, ast.Assign):
                value_tainted = _is_source(stmt.value) or bool(
                    _names_in(stmt.value) & tainted
                )
                for target in stmt.targets:
                    for name in _names_in(target):
                        if value_tainted:
                            tainted.add(name)
                        else:
                            tainted.discard(name)
            # Recurse into compound statements in the same scope.
            for field in ("body", "orelse", "finalbody"):
                nested = getattr(stmt, field, None)
                if isinstance(nested, list) and nested and isinstance(nested[0], ast.stmt):
                    self._scan_scope(nested, tainted, findings)
            for handler in getattr(stmt, "handlers", []):
                self._scan_scope(handler.body, tainted, findings)
