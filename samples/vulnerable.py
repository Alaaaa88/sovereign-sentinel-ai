"""Intentionally vulnerable sample — used to demo/test the scanner.

Do not copy this code. Every issue below should be reported by
``python3 scanner_engine.py samples/``.
"""

import hashlib
import os

# Hardcoded credential (CWE-798) — demo value only, not a real secret.
api_key = "demo-api-key-1234567890"


def run_user_command(user_input: str) -> None:
    # Shell command injection (CWE-78).
    os.system(user_input)


def evaluate(expression: str):
    # Arbitrary code execution (CWE-95).
    return eval(expression)


def weak_digest(data: bytes) -> str:
    # Broken hash algorithm (CWE-327).
    return hashlib.md5(data).hexdigest()
