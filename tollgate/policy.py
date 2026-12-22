"""The policy file: which tools exist, what they may do, and whose data they return."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

Mode = Literal["traced", "verified", "tainted"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo in a security policy must be an error


class ToolRule(Strict):
    # allow: always run.  ask: always need approval.  deny: never run.
    # guard: run freely until the session has read untrusted content, then apply `mode`.
    action: Literal["allow", "ask", "deny", "guard"]
    # untrusted: outsiders can write this text.  trusted: a source whose values can be relied on.
    # neutral: neither, such as "email sent".  The default is the cautious one.
    returns: Literal["untrusted", "neutral", "trusted"] = "untrusted"
    # Arguments that decide where an action lands. None means all of them.
    watch: list[str] | None = None
    # Argument -> allowed patterns, such as {recipients: ["*@example.com"]}. Anything else is denied.
    only: dict[str, list[str]] = Field(default_factory=dict)
    max_calls: int | None = Field(default=None, ge=1)


class Policy(Strict):
    mode: Mode = "verified"
    known: list[str] = Field(default_factory=list)  # value patterns that are always trusted
    tools: dict[str, ToolRule] = Field(default_factory=dict)


class Upstream(Strict):
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    tools: dict[str, ToolRule] = Field(default_factory=dict)


class Config(Strict):
    mode: Mode = "verified"
    known: list[str] = Field(default_factory=list)
    audit_log: str = "tollgate-audit.jsonl"
    lock_file: str = "tollgate.lock.json"
    servers: dict[str, Upstream] = Field(min_length=1)

    def policy(self) -> Policy:
        """One policy for all servers, so data read from one is tracked into another."""
        return Policy(mode=self.mode, known=self.known, tools={
            f"{server}__{tool}": rule
            for server, upstream in self.servers.items() for tool, rule in upstream.tools.items()
        })


def load_config(path: Path) -> Config:
    config = Config.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    # Paths in the file are relative to the file, not to wherever the client starts us.
    config.audit_log = str(path.parent / config.audit_log)
    config.lock_file = str(path.parent / config.lock_file)
    return config
