"""Experimental patch-suggestion helper for the gateway prototype.

Honest scope: if a local model endpoint (Ollama-compatible) is reachable
at ``AI_BRAIN_ENDPOINT``, it asks that model for a suggested replacement
line; otherwise it returns one of two canned template snippets. The
output is an unreviewed suggestion, not a verified fix, and nothing in
the maintained scanner depends on this module.
"""

import os


class SovereignAIBrain:
    def __init__(self):
        self.provider_url = os.getenv(
            "AI_BRAIN_ENDPOINT", "http://localhost:11434/api/generate"
        )

    def generate_secure_patch(self, category: str, line_code: str) -> str:
        """Return a suggested replacement line for a flagged category."""
        prompt = (
            f'Fix this vulnerable C++ code line containing {category}: '
            f'"{line_code}". Output only the secure code replacement.'
        )
        try:
            import requests

            response = requests.post(
                self.provider_url,
                json={"model": "deepseek-coder", "prompt": prompt, "stream": False},
                timeout=5,
            )
            if response.status_code == 200:
                return response.json().get("response", "").strip()
        except Exception:
            pass

        # Canned template fallbacks when no local model is reachable.
        if category == "Hardcoded_Secret":
            return (
                "// Suggestion: load the secret from the environment\n"
                'const char* private_key = std::getenv("TITAN_SECURE_KEY");'
            )
        if category == "Insecure_Crypto":
            return (
                "// Suggestion: use SHA-256 via OpenSSL EVP\n"
                "EVP_MD_CTX* context = EVP_MD_CTX_new();\n"
                "EVP_DigestInit_ex(context, EVP_sha256(), NULL);"
            )
        return "// No template suggestion for this category; review manually."
