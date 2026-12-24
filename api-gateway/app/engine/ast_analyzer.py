"""Experimental Python AST analyser for the FastAPI gateway prototype.

This is a small, honest building block: it parses Python source with the
standard-library ``ast`` module and reports the structure it finds
(functions, classes, imports, and calls). It does not do data-flow
analysis — that lives in ``taint_tracker.py`` next to this file — and it is
not part of the maintained scanner path (``scanner_engine.py`` at the repo
root). Syntax errors are reported, never raised to the caller.
"""

import ast

# Calls that are dangerous when reached with untrusted input. Flagging the
# call site alone does not prove exploitability; it is a review prompt.
DANGEROUS_CALLS = {
    "eval": "CWE-95",
    "exec": "CWE-95",
    "os.system": "CWE-78",
    "os.popen": "CWE-78",
    "subprocess.call": "CWE-78",
    "subprocess.run": "CWE-78",
    "subprocess.Popen": "CWE-78",
    "pickle.loads": "CWE-502",
    "pickle.load": "CWE-502",
    "yaml.load": "CWE-502",
}


def _dotted_name(node):
    """Return 'a.b.c' for a Name/Attribute chain, else None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


class AstAnalyzer:
    """Summarise the structure of a Python source string."""

    def analyze(self, source_code: str) -> dict:
        try:
            tree = ast.parse(source_code)
        except SyntaxError as exc:
            return {
                "parse_error": f"{exc.msg} (line {exc.lineno})",
                "functions": [],
                "classes": [],
                "imports": [],
                "calls": [],
                "dangerous_calls": [],
            }

        functions, classes, imports, calls, dangerous = [], [], [], [], []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append({"name": node.name, "line": node.lineno})
            elif isinstance(node, ast.ClassDef):
                classes.append({"name": node.name, "line": node.lineno})
            elif isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(node.module)
            elif isinstance(node, ast.Call):
                name = _dotted_name(node.func)
                if name is None:
                    continue
                calls.append({"name": name, "line": node.lineno})
                if name in DANGEROUS_CALLS:
                    dangerous.append(
                        {"name": name, "line": node.lineno, "cwe": DANGEROUS_CALLS[name]}
                    )

        return {
            "parse_error": None,
            "functions": functions,
            "classes": classes,
            "imports": sorted(set(imports)),
            "calls": calls,
            "dangerous_calls": dangerous,
        }
