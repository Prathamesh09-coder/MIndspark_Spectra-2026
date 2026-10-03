"""SensitiveDataRedactor — Redacts secrets and credentials before LLM context construction.

Ensures no API keys, bearer tokens, AWS credentials, passwords, or private keys
are ever leaked into LLM prompts.
"""

from __future__ import annotations

import re


class SensitiveDataRedactor:
    """Scans and scrubs sensitive data from text payloads."""

    SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
        # Private Keys
        ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", re.MULTILINE)),
        # AWS Access Key ID
        ("AWS_KEY", re.compile(r"\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b")),
        # AWS Secret Access Key
        ("AWS_SECRET", re.compile(r"(?i)(aws_secret_access_key|aws_secret|secret_key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?")),
        # Generic API Keys & Tokens
        ("API_KEY", re.compile(r"(?i)(api[_-]?key|apikey|secret[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{16,})['\"]?")),
        # Bearer tokens
        ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9_\-\.]{20,})\b")),
        # JWT tokens
        ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
        # Passwords in connection strings or configs
        ("PASSWORD", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?([^'\"\s]{6,})['\"]?")),
        # Postgres / DB URIs with credentials: postgres://user:pass@host
        ("DB_URI_CREDS", re.compile(r"(?i)(postgres|mysql|redis|mongodb):\/\/([^:]+):([^@]+)@")),
    ]

    def redact(self, text: str) -> str:
        """Replace all recognized secrets with redacted placeholders."""
        if not text:
            return text

        scrubbed = text

        # Handle DB URI credentials first
        scrubbed = re.sub(
            r"(?i)(postgresql|postgres|mysql|redis|mongodb):\/\/([^:]+):([^@]+)@",
            r"\1://\2:[REDACTED_CREDENTIALS]@",
            scrubbed,
        )

        for label, pattern in self.SECRET_PATTERNS:
            if label == "DB_URI_CREDS":
                continue
            if label == "PRIVATE_KEY":
                scrubbed = pattern.sub("[REDACTED_PRIVATE_KEY]", scrubbed)
            elif label in ("AWS_SECRET", "API_KEY", "PASSWORD"):
                # Replace the captured secret group
                scrubbed = pattern.sub(r"\1: [REDACTED_\1]", scrubbed)
            elif label == "BEARER_TOKEN":
                scrubbed = pattern.sub("Bearer [REDACTED_TOKEN]", scrubbed)
            elif label == "JWT_TOKEN":
                scrubbed = pattern.sub("[REDACTED_JWT]", scrubbed)
            elif label == "AWS_KEY":
                scrubbed = pattern.sub("[REDACTED_AWS_KEY]", scrubbed)

        return scrubbed
