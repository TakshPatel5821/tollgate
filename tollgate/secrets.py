"""Find credentials, to keep them out of the model's context and out of tool calls."""
from __future__ import annotations

import re

PATTERNS = {
    "aws-access-key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github-token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b",
    "slack-token": r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}",
    "ai-api-key": r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}",
    "stripe-key": r"\b[rs]k_live_[A-Za-z0-9]{20,}\b",
    "jwt": r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    "private-key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
}
_ANY = re.compile("|".join(f"(?P<{name.replace('-', '_')}>{p})" for name, p in PATTERNS.items()))


def redact(text: str) -> tuple[str, list[str]]:
    """Return the text with credentials replaced, and the kinds that were found."""
    found: list[str] = []

    def replace(match: re.Match) -> str:
        kind = match.lastgroup.replace("_", "-")
        found.append(kind)
        return f"[redacted {kind}]"

    return _ANY.sub(replace, text), found
