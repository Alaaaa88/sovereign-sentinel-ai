#!/usr/bin/env python3
"""HTML report helper for Sovereign Sentinel AI.

Historically this module generated a report from hardcoded mock findings
with invented metrics. It now renders *real* scan results produced by
``scanner_engine`` — every number in the report comes from an actual scan.

Usage:
    python3 sentinel_core.py [PATH] [--output report.html]

Equivalent to:
    python3 scanner_engine.py [PATH] --format html --output report.html
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from scanner_engine import Finding, ScanResult, ScannerError, render_html, scan


def generate_html_report(findings, output_path="report.html", files_scanned=None):
    """Write an HTML report for *findings* and return the output path.

    ``findings`` may be a ``ScanResult``, a list of ``Finding`` objects, or a
    list of dicts with the keys produced by ``Finding.to_dict()`` (legacy
    dicts with ``cwe``/``desc``/``severity``/``fix`` are also accepted).
    """
    if isinstance(findings, ScanResult):
        result = findings
    else:
        normalised = []
        for item in findings:
            if isinstance(item, Finding):
                normalised.append(item)
            elif isinstance(item, dict) and "rule_id" in item:
                normalised.append(Finding(**item))
            elif isinstance(item, dict):  # legacy {cwe, desc, severity, fix}
                normalised.append(Finding(
                    rule_id="legacy", title=item.get("desc", "Finding"),
                    severity=str(item.get("severity", "medium")).lower(),
                    cwe=item.get("cwe", ""), file=item.get("file", ""),
                    line=int(item.get("line", 0)), column=1, snippet="",
                    message=item.get("desc", ""), remediation=item.get("fix", ""),
                ))
            else:
                raise TypeError(f"Unsupported finding type: {type(item)!r}")
        result = ScanResult(
            findings=normalised,
            files_scanned=files_scanned if files_scanned is not None else 0,
        )
    path = Path(output_path)
    path.write_text(render_html(result), encoding="utf-8")
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan a path and write an HTML security report."
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="file or directory to scan (default: current directory)")
    parser.add_argument("--output", "-o", default="report.html",
                        help="report file to write (default: report.html)")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="exclude paths matching GLOB (repeatable)")
    args = parser.parse_args(argv)
    try:
        result = scan(args.path, excludes=args.exclude)
    except ScannerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    generate_html_report(result, args.output)
    print(f"HTML report written to {args.output} "
          f"({len(result.findings)} finding(s) in {result.files_scanned} file(s)).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
