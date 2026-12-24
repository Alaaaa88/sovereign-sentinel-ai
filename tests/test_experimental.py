"""Tests for the experimental gateway modules (ast analyser, taint
tracker, graph parser, defender, payload helper).

The gateway lives under ``api-gateway/`` (a hyphenated directory), so the
modules are loaded by file path instead of package import. Everything
here uses only the standard library.
"""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "api-gateway" / "app"


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, APP / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ast_analyzer = load("ast_analyzer", "engine/ast_analyzer.py")
taint_tracker = load("taint_tracker", "engine/taint_tracker.py")
graph_parser = load("graph_parser", "graph_engine/parser.py")
defender = load("defender", "defender.py")


class TestAstAnalyzer(unittest.TestCase):
    def test_structure_and_dangerous_calls(self):
        result = ast_analyzer.AstAnalyzer().analyze(
            "import os\n\ndef run(cmd):\n    return eval(cmd)\n"
        )
        self.assertIsNone(result["parse_error"])
        self.assertEqual([f["name"] for f in result["functions"]], ["run"])
        self.assertEqual(result["imports"], ["os"])
        self.assertEqual(
            result["dangerous_calls"],
            [{"name": "eval", "line": 4, "cwe": "CWE-95"}],
        )

    def test_syntax_error_is_reported_not_raised(self):
        result = ast_analyzer.AstAnalyzer().analyze("def broken(:\n")
        self.assertIsNotNone(result["parse_error"])
        self.assertEqual(result["functions"], [])


class TestTaintTracker(unittest.TestCase):
    def test_input_to_os_system(self):
        findings = taint_tracker.TaintTracker().analyze(
            "import os\ncmd = input('cmd: ')\nos.system(cmd)\n"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["sink"], "os.system")
        self.assertEqual(findings[0]["cwe"], "CWE-78")
        self.assertEqual(findings[0]["tainted_variables"], ["cmd"])

    def test_taint_propagates_through_assignment(self):
        findings = taint_tracker.TaintTracker().analyze(
            "data = input()\ncopy = data\neval(copy)\n"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["tainted_variables"], ["copy"])

    def test_clean_value_is_not_flagged(self):
        findings = taint_tracker.TaintTracker().analyze(
            "cmd = 'ls'\nimport os\nos.system(cmd)\n"
        )
        self.assertEqual(findings, [])

    def test_reassignment_clears_taint(self):
        findings = taint_tracker.TaintTracker().analyze(
            "cmd = input()\ncmd = 'ls'\nimport os\nos.system(cmd)\n"
        )
        self.assertEqual(findings, [])


class TestGraphParser(unittest.TestCase):
    def test_python_nodes_and_edges(self):
        graph = graph_parser.CodeParser().parse_code(
            "def helper():\n    pass\n\ndef main():\n    return helper()\n"
        )
        self.assertEqual(graph["language"], "python")
        self.assertEqual(
            {n["name"] for n in graph["nodes"]}, {"helper", "main"}
        )
        self.assertIn(
            {"from": "main", "to": "helper", "type": "CALLS", "line": 5},
            graph["edges"],
        )

    def test_c_like_fallback(self):
        graph = graph_parser.CodeParser().parse_code(
            "int main() { return 0; }\n"
        )
        self.assertIn("regex fallback", graph["language"])
        self.assertEqual([n["name"] for n in graph["nodes"]], ["main"])


class TestDefender(unittest.TestCase):
    def test_sink_names(self):
        d = defender.RealTimeDefender()
        self.assertEqual(d.check_taint("os.system"), "CRITICAL_VULNERABILITY_FOUND")
        self.assertEqual(d.check_taint("print"), "SAFE")


if __name__ == "__main__":
    unittest.main()
