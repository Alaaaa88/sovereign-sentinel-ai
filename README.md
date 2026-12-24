# Sovereign Sentinel AI

[![CI](https://github.com/Alaaaa88/sovereign-sentinel-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/Alaaaa88/sovereign-sentinel-ai/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![SARIF 2.1.0](https://img.shields.io/badge/report-SARIF%202.1.0-green.svg)](https://sarifweb.azurewebsites.net/)

**A lightweight, dependency-free SAST scanner that flags common vulnerability
patterns in C/C++, Python, and JavaScript/TypeScript, maps each finding to a
CWE, and emits text, JSON, HTML, or SARIF reports for CI.**

Built by **Alaa Aljohani** — an application-security and business-systems
student building security tooling in the open. Despite the name, there is no
machine-learning model in the scanner today: detection is pattern rules plus
Python AST analysis, described honestly below.

## What it detects

| Area | Examples | CWE |
| --- | --- | --- |
| Unsafe C/C++ string functions | `gets`, `strcpy`, `strcat`, `sprintf` | CWE-120 |
| Command injection | C `system`/`popen`, Python `os.system`, `subprocess(..., shell=True)` | CWE-78 |
| Code injection | Python/JS `eval`, Python `exec` | CWE-95 |
| Unsafe deserialisation | Python `pickle.loads`, `yaml.load` without `SafeLoader` | CWE-502 |
| Hardcoded secrets | credential-looking assignments (values are masked in reports) | CWE-798 |
| Weak cryptography | MD5 / SHA-1 usage | CWE-327 |
| XSS sinks (JS/TS) | `innerHTML =`, `document.write()` | CWE-79 |

Every finding includes the file, line, column, a code snippet, severity
(`low`/`medium`/`high`/`critical`), the CWE, an explanation, and a concrete
remediation.

## How it works

```mermaid
flowchart LR
    A[Target path] --> B[File discovery<br/>skips .git, venvs,<br/>node_modules, build,<br/>binaries, symlinks]
    B --> C[Pattern rules<br/>rules.json regexes<br/>scoped by extension]
    B --> D[Python AST checks<br/>eval / exec / os.system<br/>pickle / yaml / secrets]
    C --> E[Findings<br/>severity + CWE +<br/>remediation]
    D --> E
    E --> F{Report}
    F --> G[Text]
    F --> H[JSON]
    F --> I[HTML]
    F --> J[SARIF 2.1.0<br/>GitHub code scanning]
    E --> K[Exit code<br/>--fail-on gate]
```

Two design choices worth noting:

- **Python is checked via its AST, not text matching**, so `eval(` inside a
  comment or string is not flagged, while a real `eval()` call is.
- **Rules are data, not code.** `rules.json` holds the regex rules with
  severity, CWE, and remediation text; you can supply your own with
  `--rules` without touching the scanner.

## Quickstart

Requires Python 3.10+. No dependencies to install.

```bash
git clone https://github.com/Alaaaa88/sovereign-sentinel-ai.git
cd sovereign-sentinel-ai

# Scan the bundled samples (intentionally vulnerable + safe counterparts)
python3 scanner_engine.py samples
```

Real output:

```text
Scan complete. Scanned 4 file(s), found 5 issue(s) (0 critical, 4 high, 1 medium, 0 low).
- [HIGH] vulnerable.cpp:7 Unbounded string copy (strcpy) (CWE-120) — strcpy() copies without checking the destination buffer size.
- [HIGH] vulnerable.py:11 Hardcoded secret (CWE-798) — A credential appears to be hardcoded in source code.
- [HIGH] vulnerable.py:16 Shell command via os.system() (CWE-78) — os.system() runs a shell command; unsanitised input enables command injection.
- [HIGH] vulnerable.py:21 Use of eval() (CWE-95) — eval() executes arbitrary code from its argument.
- [MEDIUM] vulnerable.py:26 Weak hash algorithm (CWE-327) — MD5/SHA-1 are broken for security purposes.
```

The command exits with status `1` because high-severity findings exist —
that is the CI gate working as intended.

## Usage

```bash
python3 scanner_engine.py [PATH] [options]
```

| Option | Description |
| --- | --- |
| `--format text\|json\|html\|sarif` | Report format (default `text`) |
| `--output FILE` / `-o FILE` | Write the report to a file instead of stdout |
| `--fail-on none\|low\|medium\|high\|critical` | Exit `1` if a finding at/above this severity exists (default `high`) |
| `--exclude GLOB` | Exclude matching paths; repeatable (e.g. `--exclude 'tests/*'`) |
| `--rules FILE` | Use a custom rules file instead of the bundled `rules.json` |
| `--version` | Print the scanner version |

Exit codes: `0` = no finding at/above the `--fail-on` threshold,
`1` = threshold met, `2` = usage error (missing path, invalid rules, ...).

Examples:

```bash
# JSON report for tooling
python3 scanner_engine.py src --format json --output report.json

# HTML report for humans (sentinel_core.py is a shortcut for this)
python3 sentinel_core.py src --output report.html

# SARIF for GitHub code scanning
python3 scanner_engine.py . --format sarif --output results.sarif --fail-on none

# Report-only mode: never fail the build
python3 scanner_engine.py . --fail-on none --exclude 'tests/*'
```

### Suppressing a finding

Add a comment on the flagged line, optionally naming the rule:

```cpp
strcpy(dst, src);  // sentinel: ignore c-strcpy (dst is sized by the caller)
```

## GitHub Action

This repository is also a composite GitHub Action (`action.yml`):

```yaml
- uses: actions/checkout@v4
- name: Sovereign Sentinel AI scan
  uses: Alaaaa88/sovereign-sentinel-ai@main
  with:
    scan-path: src
    fail-on: high
```

To publish results to GitHub code scanning, emit SARIF and upload it:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - name: Sovereign Sentinel AI scan (SARIF)
    uses: Alaaaa88/sovereign-sentinel-ai@main
    with:
      scan-path: .
      format: sarif
      output: results.sarif
      fail-on: none
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: results.sarif
```

## Tests

38 unit tests cover the pattern rules, Python AST checks, traversal
exclusions, suppression comments, secret masking, all four report formats
(including SARIF structure and HTML escaping), CLI exit codes, the API
gateway scanner, and the experimental gateway modules below. They run on
the standard library alone:

```bash
python3 -m unittest discover -s tests -v
# or, if pytest is installed:
python3 -m pytest tests/ -v
```

CI (`.github/workflows/ci.yml`) runs the tests on Python 3.10–3.12 and
self-scans this repository, excluding the intentionally vulnerable fixtures.

## Project structure

```text
sovereign-sentinel-ai/
├── scanner_engine.py        # The scanner: rules engine, AST checks, CLI, reports
├── sentinel_core.py         # Shortcut: scan + write an HTML report
├── rules.json               # Pattern rules (regex, severity, CWE, remediation)
├── action.yml               # Composite GitHub Action wrapping the scanner
├── samples/                 # Vulnerable + safe sample files used in demos/tests
├── tests/                   # Unit tests (unittest/pytest compatible)
│   ├── test_scanner.py      #   maintained scanner
│   ├── test_experimental.py #   experimental gateway modules
│   └── fixtures/            #   intentionally vulnerable inputs
├── .github/workflows/
│   ├── ci.yml               # Tests (3.10–3.12) + repository self-scan
│   └── security-scan.yml    # Demo: run the action on samples/, upload SARIF
├── core-engine/             # Experimental C++20 prototype (see below)
└── api-gateway/             # Experimental FastAPI prototype (see below)
```

### Experimental components

These are learning prototypes, **not** part of the maintained scanner path,
and are documented as such so nobody mistakes them for production code:

The maintained product is the Python scanner CLI above. The two
components below are learning prototypes with a clear, smaller job each;
neither is required to run the scanner, and neither is production code:

- **`core-engine/`** — a small C++20 program (`src/main.cpp`,
  `src/parser.cpp`) that reads source from stdin and emits JSON findings for
  hardcoded-secret and weak-crypto patterns. It requires the
  [nlohmann/json](https://github.com/nlohmann/json) library to build
  (`cmake -S core-engine -B core-engine/build && cmake --build core-engine/build`).
- **`api-gateway/`** — a FastAPI app exposing `POST /analyze` for submitted
  code snippets, using a small line-pattern checker
  (`app/security_scanner.py`). Around it sit tested prototype modules:
  `app/engine/ast_analyzer.py` (Python AST structure + dangerous-call
  listing), `app/engine/taint_tracker.py` (intra-procedural source→sink
  taint tracking — one scope at a time, no cross-function flow),
  `app/graph_engine/` (code-to-graph parsing with optional Neo4j storage;
  credentials come from the environment, never from code), and
  `app/ai_brain.py` (patch suggestions from a local model endpoint when
  one is reachable, canned templates otherwise). Dependencies are in
  `requirements.txt`; the scanner itself needs none of them.

## Limitations (honest scope)

- **No data-flow/taint analysis in the maintained scanner.** It flags
  dangerous calls and patterns; it does not prove that user input reaches
  them, and it will miss vulnerabilities that require cross-function
  reasoning. (A small intra-procedural taint prototype exists in the
  experimental gateway; it is not wired into the scanner yet.)
- **Pattern rules can false-positive** on comments/strings in non-Python
  languages (Python avoids this via AST). Use `sentinel: ignore` sparingly
  and with a reason.
- **Coverage is deliberately narrow**: the rule set above, for
  C/C++, Python, and JS/TS primarily. It complements — does not replace —
  established SAST tools such as Semgrep, CodeQL, or Bandit.
- A clean report means "none of these patterns were found", not "this code
  is secure".

## Roadmap

- [ ] Wire the gateway's intra-procedural taint prototype into the scanner
      behind a flag, with false-positive measurement on real code first
- [ ] More rules: SQL injection patterns, insecure TLS, XXE, path traversal
- [ ] Baseline file support (only report *new* findings in CI)
- [ ] Publish tagged releases of the GitHub Action
- [ ] Decide the fate of the C++ and API prototypes: finish, or archive

## Contributing & security

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add rules and tests, and
[SECURITY.md](SECURITY.md) for reporting issues in the tool itself.

## License

Released under the [MIT License](LICENSE).
