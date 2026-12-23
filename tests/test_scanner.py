"""Tests for scanner_engine.py, sentinel_core.py, and the API scanner.

Runnable with either runner (no third-party dependencies):
    python3 -m unittest discover -s tests -v
    python3 -m pytest tests/ -v        # if pytest is installed
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import scanner_engine as se  # noqa: E402
import sentinel_core  # noqa: E402


def scan_source(filename: str, source: str) -> se.ScanResult:
    """Write *source* to a temp file and scan it."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return se.scan(path)


def rule_ids(result: se.ScanResult):
    return {f.rule_id for f in result.findings}


class TestPatternRules(unittest.TestCase):
    def test_strcpy_in_sample_is_cwe_120_high(self):
        result = se.scan(REPO / "samples" / "vulnerable.cpp")
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual(finding.rule_id, "c-strcpy")
        self.assertEqual(finding.cwe, "CWE-120")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.line, 7)

    def test_gets_is_critical(self):
        result = scan_source("a.c", "int main(void) { char b[8]; gets(b); }\n")
        self.assertIn("c-gets", rule_ids(result))
        self.assertEqual(result.findings[0].severity, "critical")

    def test_sprintf_and_system(self):
        result = scan_source(
            "a.cpp", 'sprintf(buf, "%s", x);\nsystem(cmd);\n'
        )
        self.assertEqual(rule_ids(result), {"c-sprintf", "c-system"})

    def test_js_rules(self):
        result = scan_source(
            "a.js", "el.innerHTML = userInput;\neval(code);\n"
        )
        self.assertEqual(rule_ids(result), {"js-inner-html", "js-eval"})

    def test_safe_samples_have_no_findings(self):
        for name in ("safe.py", "safe.cpp"):
            result = se.scan(REPO / "samples" / name)
            self.assertEqual(result.findings, [], f"{name} should be clean")

    def test_word_boundary_avoids_false_positive(self):
        # "my_strcpy_wrapper" / "targetSystem(" must not match strcpy/system.
        result = scan_source("a.cpp", "my_strcpy_wrapper(a, b);\ntargetSystem(x);\n")
        self.assertEqual(result.findings, [])

    def test_suppression_comment(self):
        result = scan_source(
            "a.cpp",
            'strcpy(a, b);  // sentinel: ignore c-strcpy (reviewed)\n'
            "strcpy(c, d);\n",
        )
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].line, 2)

    def test_hardcoded_secret_is_masked_in_snippet(self):
        result = scan_source("a.js", 'const api_key = "supersecretvalue123";\n')
        self.assertIn("hardcoded-secret", rule_ids(result))
        self.assertNotIn("supersecretvalue123", result.findings[0].snippet)


class TestPythonAstChecks(unittest.TestCase):
    def test_vulnerable_python_sample(self):
        result = se.scan(REPO / "samples" / "vulnerable.py")
        self.assertEqual(
            rule_ids(result),
            {"py-hardcoded-secret", "py-os-system", "py-eval", "py-weak-hash"},
        )

    def test_eval_in_comment_or_string_is_not_flagged(self):
        result = scan_source(
            "a.py", "# never use eval(x)\nmsg = 'eval(x) is dangerous'\n"
        )
        self.assertEqual(result.findings, [])

    def test_shell_true_pickle_yaml(self):
        result = scan_source(
            "a.py",
            "import subprocess, pickle, yaml\n"
            "subprocess.run(cmd, shell=True)\n"
            "data = pickle.loads(blob)\n"
            "cfg = yaml.load(text)\n"
            "safe = yaml.load(text, Loader=yaml.SafeLoader)\n",
        )
        self.assertEqual(
            rule_ids(result), {"py-shell-true", "py-pickle", "py-yaml-load"}
        )

    def test_syntax_error_does_not_crash(self):
        result = scan_source("a.py", "def broken(:\n")
        self.assertEqual(result.files_scanned, 1)


class TestTraversal(unittest.TestCase):
    def test_skips_vcs_venv_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.py").write_text("x = 1\n")
            for skipped in (".git", ".venv", "node_modules", "build"):
                d = root / skipped
                d.mkdir()
                (d / "bad.py").write_text("eval(x)\n")
            (root / "blob.py").write_bytes(b"\x00\x01eval(x)")
            result = se.scan(root)
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.findings, [])

    def test_exclude_glob(self):
        result = se.scan(REPO / "samples", excludes=["vulnerable.*"])
        self.assertEqual(result.findings, [])

    def test_missing_path_raises(self):
        with self.assertRaises(se.ScannerError):
            se.scan(REPO / "does-not-exist")


class TestReports(unittest.TestCase):
    def setUp(self):
        self.result = se.scan(REPO / "samples")
        self.rules = se.load_rules()

    def test_json_structure(self):
        payload = json.loads(se.render_json(self.result))
        self.assertEqual(payload["files_scanned"], 4)
        self.assertEqual(payload["summary"]["high"], 4)
        self.assertEqual(payload["summary"]["medium"], 1)
        first = payload["findings"][0]
        for key in ("rule_id", "title", "severity", "cwe", "file", "line",
                    "column", "snippet", "message", "remediation"):
            self.assertIn(key, first)

    def test_sarif_structure(self):
        sarif = json.loads(se.render_sarif(self.result, self.rules))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "Sovereign Sentinel AI")
        declared = {r["id"] for r in driver["rules"]}
        self.assertEqual(len(run["results"]), len(self.result.findings))
        for res in run["results"]:
            self.assertIn(res["ruleId"], declared)
            self.assertIn(res["level"], {"note", "warning", "error"})
            region = res["locations"][0]["physicalLocation"]["region"]
            self.assertGreaterEqual(region["startLine"], 1)

    def test_html_escapes_snippets_and_uses_real_counts(self):
        evil = se.ScanResult(
            findings=[se.Finding(
                rule_id="x", title="<script>alert(1)</script>", severity="high",
                cwe="CWE-79", file="a.js", line=1, column=1,
                snippet="<img src=x onerror=alert(1)>", message="m",
                remediation="r",
            )],
            files_scanned=3,
        )
        page = se.render_html(evil)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("<b>3</b>Files scanned", page)

    def test_sentinel_core_writes_real_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            sentinel_core.generate_html_report(self.result, out)
            page = out.read_text(encoding="utf-8")
            self.assertIn("vulnerable.cpp:7", page)
            self.assertIn("<b>4</b>Files scanned", page)


class TestRulesLoading(unittest.TestCase):
    def test_default_rules_load_and_are_unique(self):
        rules = se.load_rules()
        self.assertGreaterEqual(len(rules), 8)
        self.assertEqual(len({r.id for r in rules}), len(rules))

    def test_legacy_literal_rules_still_work(self):
        legacy = {"rules": [{
            "pattern": "gets(", "pattern_type": "literal", "severity": "CRITICAL",
            "description": "Buffer Overflow", "cwe": "CWE-120",
            "recommendation": "Use fgets().",
        }]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps(legacy))
            rules = se.load_rules(path)
        self.assertEqual(rules[0].severity, "critical")
        self.assertEqual(rules[0].remediation, "Use fgets().")

    def test_invalid_rules_raise_scanner_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text("{not json")
            with self.assertRaises(se.ScannerError):
                se.load_rules(path)


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "scanner_engine.py"), *args],
            capture_output=True, text=True, cwd=REPO,
        )

    def test_exit_1_on_high_findings_by_default(self):
        proc = self.run_cli("samples/vulnerable.cpp")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("CWE-120", proc.stdout)

    def test_exit_0_with_fail_on_none(self):
        proc = self.run_cli("samples", "--fail-on", "none")
        self.assertEqual(proc.returncode, 0)

    def test_exit_0_on_clean_code(self):
        proc = self.run_cli("samples/safe.py")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("found 0 issue(s)", proc.stdout)

    def test_exit_2_on_missing_path(self):
        proc = self.run_cli("no-such-path")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error:", proc.stderr)

    def test_json_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = self.run_cli(
                "samples", "--format", "json", "--fail-on", "none",
                "--output", str(out),
            )
            self.assertEqual(proc.returncode, 0)
            payload = json.loads(out.read_text())
            self.assertEqual(len(payload["findings"]), 5)


class TestApiGatewayScanner(unittest.TestCase):
    def load_scanner(self):
        path = REPO / "api-gateway" / "app" / "security_scanner.py"
        spec = importlib.util.spec_from_file_location("security_scanner", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.SecurityScanner()

    def test_findings_match_api_response_model(self):
        findings = self.load_scanner().analyze('strcpy(a, b);\npassword = "hunter2secret"\n')
        self.assertEqual(len(findings), 2)
        for finding in findings:
            # main.py's Finding model requires exactly these keys.
            self.assertEqual(
                set(finding),
                {"issue", "severity", "line", "explanation", "recommended_fix"},
            )

    def test_plain_select_is_not_sql_injection(self):
        scanner = self.load_scanner()
        self.assertEqual(scanner.analyze('query = "SELECT * FROM users"\n'), [])
        flagged = scanner.analyze('query = "SELECT * FROM users WHERE id=" + user_id\n')
        self.assertEqual([f["issue"] for f in flagged], ["SQL Injection"])


if __name__ == "__main__":
    unittest.main()
