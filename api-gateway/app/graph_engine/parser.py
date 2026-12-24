"""Experimental code-to-graph parser for the Neo4j prototype.

Turns source code into a small node/edge structure (functions and the
calls between them) that ``orchestrator.py`` can store in a graph
database. Python source is parsed properly with ``ast``; anything else
falls back to a deliberately simple regex for C-like function definitions,
which is labelled as such in the result. This is a learning prototype,
not part of the maintained scanner (``scanner_engine.py``).
"""

import ast
import re

_C_FUNCTION = re.compile(
    r"^\s*(?:[\w:*&<>]+\s+)+(\w+)\s*\([^;{}]*\)\s*\{", re.MULTILINE
)


class CodeParser:
    """Parse source into {'language', 'nodes', 'edges'} dictionaries."""

    def parse_code(self, source) -> dict:
        if isinstance(source, bytes):
            source = source.decode("utf-8", errors="replace")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return self._parse_c_like(source)
        return self._parse_python(tree)

    def _parse_python(self, tree) -> dict:
        nodes, edges = [], []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                nodes.append(
                    {"type": "Function", "name": node.name, "line": node.lineno}
                )
                for child in ast.walk(node):
                    if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                        edges.append(
                            {
                                "from": node.name,
                                "to": child.func.id,
                                "type": "CALLS",
                                "line": child.lineno,
                            }
                        )
            elif isinstance(node, ast.ClassDef):
                nodes.append({"type": "Class", "name": node.name, "line": node.lineno})
        return {"language": "python", "nodes": nodes, "edges": edges}

    def _parse_c_like(self, source: str) -> dict:
        nodes = [
            {"type": "Function", "name": match.group(1), "line": None}
            for match in _C_FUNCTION.finditer(source)
        ]
        return {"language": "c-like (regex fallback)", "nodes": nodes, "edges": []}
