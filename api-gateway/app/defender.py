"""Experimental sink checker for the gateway prototype.

Given a call name (``"os.system"``) or an ``ast.Call`` node, report
whether it is a known dangerous sink. This only names the sink; proving
that untrusted input reaches it is ``engine/taint_tracker.py``'s job.
"""

import ast

DANGEROUS_SINKS = {"system", "exec", "eval", "memcpy", "strcpy", "gets"}


class RealTimeDefender:
    def check_taint(self, node) -> str:
        name = self._call_name(node)
        if name and name.rsplit(".", 1)[-1] in DANGEROUS_SINKS:
            return "CRITICAL_VULNERABILITY_FOUND"
        return "SAFE"

    @staticmethod
    def _call_name(node):
        if isinstance(node, str):
            return node
        if isinstance(node, ast.Call):
            node = node.func
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            return ".".join(reversed(parts))
        return None
