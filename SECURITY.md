# Security Policy

## Reporting a vulnerability

If you find a security issue in Sovereign Sentinel AI itself — for example a
way for scanned code to execute commands on the machine running the scanner,
or a report format that allows script injection — please report it privately
instead of opening a public issue:

- Use GitHub's **private vulnerability reporting** on this repository
  (Security tab → "Report a vulnerability"), if enabled; or
- Contact the maintainer, Alaa Aljohani, through her GitHub profile:
  https://github.com/Alaaaa88

Please include a minimal reproduction (the input file and the exact command)
and the scanner version (`python3 scanner_engine.py --version`).

## Scope notes

- The scanner only reads files; it never executes scanned code.
- Findings are pattern/AST-based heuristics. A clean report does **not**
  guarantee that code is secure, and a finding is not proof of
  exploitability — always review in context.
- Sample files under `samples/` and `test/` are intentionally vulnerable
  fixtures for testing the scanner. They are not vulnerabilities in the
  tool itself.
- Never commit real credentials. If a secret is ever committed, rotate it
  immediately; removing it from the latest commit is not enough.
