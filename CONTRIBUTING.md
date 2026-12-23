# Contributing

Thanks for your interest in Sovereign Sentinel AI. This is a small,
learning-focused SAST project; contributions that keep it accurate, tested,
and honest about its scope are very welcome.

## Development setup

The scanner and its tests use only the Python standard library (3.10+):

```bash
git clone https://github.com/Alaaaa88/sovereign-sentinel-ai.git
cd sovereign-sentinel-ai
python3 -m unittest discover -s tests -v
python3 scanner_engine.py samples
```

The optional FastAPI gateway under `api-gateway/` has its own dependencies:

```bash
pip install -r requirements.txt
```

## Adding a detection rule

1. Add the rule to `rules.json` with a unique `id`, a regex `pattern`
   scoped to the right `extensions`, a `severity`
   (`low`/`medium`/`high`/`critical`), a `cwe`, a clear `message`, and a
   concrete `remediation`.
2. Prefer precision over recall: a rule that flags safe code will be
   disabled by users. Use word boundaries (`\b`) and think about comments,
   strings, and similarly named functions.
3. Add tests in `tests/test_scanner.py`: at least one vulnerable snippet
   that must be flagged and one safe snippet that must not be.
4. Run the full test suite and the self-scan before opening a PR:

```bash
python3 -m unittest discover -s tests -v
python3 scanner_engine.py . --exclude 'samples/*' --exclude 'test/*' \
    --exclude 'test_vulnerabilities.py'
```

## Pull requests

- Keep changes focused; explain *why* in the PR description.
- New behaviour needs tests. Bug fixes should include a regression test.
- Do not commit generated reports, binaries, build directories, or zip
  archives — `.gitignore` covers the common cases.
- Documentation claims must match what the code actually does. No
  benchmark numbers without a reproducible benchmark in the repo.
