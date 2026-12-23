"""Safe counterparts to vulnerable.py — the scanner should report nothing."""

import ast
import hashlib
import os
import subprocess


def load_api_key() -> str:
    # Secret comes from the environment, not the source tree.
    return os.environ["API_KEY"]


def list_directory(path: str) -> str:
    # Argument list, no shell: user input cannot inject extra commands.
    completed = subprocess.run(
        ["ls", path], shell=False, capture_output=True, text=True, check=True
    )
    return completed.stdout


def parse_literal(text: str):
    # literal_eval only builds Python literals; it cannot execute code.
    return ast.literal_eval(text)


def strong_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
