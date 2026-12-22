"""Append-only log. Each line includes the hash of the one before, so edits are detectable."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tollgate.secrets import redact

START = "0" * 64


def _digest(entry: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self.last = START
        if path.exists() and (lines := path.read_text(encoding="utf-8").splitlines()):
            self.last = json.loads(lines[-1])["hash"]

    def write(self, event: str, **fields: Any) -> None:
        entry = {"time": datetime.now(timezone.utc).isoformat(), "event": event, **fields, "previous": self.last}
        entry = json.loads(redact(json.dumps(entry, default=str))[0])  # never store a credential
        entry["hash"] = self.last = _digest(entry)
        with open(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as file:
            file.write(json.dumps(entry) + "\n")


def verify(path: Path) -> tuple[int, int | None]:
    """Return (entries, first broken line or None)."""
    previous, count = START, 0
    for count, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            entry = json.loads(line)
            claimed = entry.pop("hash")
            intact = entry["previous"] == previous and _digest(entry) == claimed
        except (ValueError, KeyError, TypeError, AttributeError):
            intact = False
        if not intact:
            return count, count
        previous = claimed
    return count, None
