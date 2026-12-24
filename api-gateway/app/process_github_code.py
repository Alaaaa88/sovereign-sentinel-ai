"""Experimental helper: analyse code carried in a GitHub-style payload.

Honest scope: this does not call the GitHub API and does not post
comments. It takes a payload dictionary that already contains source
files (``{"files": [{"filename": ..., "content": ...}, ...]}``, the shape
a webhook handler would assemble after fetching them) and runs the
gateway's AST analyser and taint tracker over each Python file.
"""

try:  # package import vs direct script execution
    from .engine.ast_analyzer import AstAnalyzer
    from .engine.taint_tracker import TaintTracker
except ImportError:  # pragma: no cover
    from engine.ast_analyzer import AstAnalyzer
    from engine.taint_tracker import TaintTracker


def process_github_code(payload: dict) -> list:
    analyzer = AstAnalyzer()
    tracker = TaintTracker()
    results = []
    for entry in payload.get("files", []):
        filename = entry.get("filename", "<unknown>")
        content = entry.get("content", "")
        if not filename.endswith(".py"):
            results.append({"filename": filename, "skipped": "not a Python file"})
            continue
        results.append(
            {
                "filename": filename,
                "structure": analyzer.analyze(content),
                "taint_findings": tracker.analyze(content),
            }
        )
    return results
