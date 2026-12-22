"""Decide whether a tool call may run. No I/O and no model, so every decision is repeatable.

The idea: a prompt injection has to get in through something the agent reads, and does harm
through something the agent does. The engine remembers what was read from untrusted sources
and looks for it in the arguments of actions that matter.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Iterator, Literal

from tollgate.policy import Policy, ToolRule
from tollgate.secrets import redact

# Parts of free text that can send someone, or something, somewhere: links, addresses,
# and account-number-like tokens.
_POINTERS = re.compile(
    r"https?://[^\s\"'<>)\]]+"
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
    r"|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s\"'<>)\]]*)?"
    r"|\b(?=[a-z]*\d)[a-z0-9]{10,}\b"
)


@dataclass(frozen=True)
class Decision:
    verdict: Literal["allow", "ask", "deny"]
    rule: str    # short stable name, for the audit log
    reason: str  # for the person approving the call


def normalize(text: str) -> str:
    """Undo cheap disguises: case, spacing, full-width letters and invisible characters."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join(text.lower().split())


def leaves(value: Any) -> Iterator[str]:
    """Every scalar inside a JSON value, as normalized text."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from leaves(key)
            yield from leaves(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from leaves(item)
    elif value is not None and not isinstance(value, bool):
        if text := normalize(str(value)):
            yield text


def pointers(text: str) -> list[str]:
    return [match.rstrip(".,;:!?") for match in _POINTERS.findall(text)]


def appears_in(value: str, corpus: list[str]) -> bool:
    """Whole-token match, so '13' is not found inside '2013'."""
    pattern = re.compile(rf"(?<!\w){re.escape(value)}(?!\w)")
    return any(pattern.search(text) for text in corpus)


@dataclass
class Engine:
    policy: Policy
    tainted_by: list[str] = field(default_factory=list)
    untrusted: list[str] = field(default_factory=list)
    trusted: list[str] = field(default_factory=list)
    calls: dict[str, int] = field(default_factory=dict)

    def observe(self, tool: str, result: str) -> None:
        """Remember what a tool returned."""
        rule = self.policy.tools[tool]
        if rule.returns == "untrusted":
            self.untrusted.append(normalize(result))
            if tool not in self.tainted_by:
                self.tainted_by.append(tool)
        elif rule.returns == "trusted":
            self.trusted.append(normalize(result))

    def decide(self, tool: str, args: dict[str, Any]) -> Decision:
        rule = self.policy.tools.get(tool)
        if rule is None:
            return Decision("deny", "not-in-policy", f"{tool} is not in the policy")
        if rule.action == "deny":
            return Decision("deny", "denied-tool", f"the policy forbids {tool}")
        if found := redact(repr(args))[1]:
            return Decision("deny", "secret-in-arguments", f"the call contains a credential ({found[0]})")
        for name, allowed in rule.only.items():
            values = list(leaves(args.get(name)))
            if not values:  # leaving it out would let the server pick a default
                return Decision("deny", "value-not-allowed", f"{name} is required by the policy")
            for value in values:
                if not any(fnmatchcase(value, normalize(p)) for p in allowed):
                    return Decision("deny", "value-not-allowed", f"{name}={value!r} is outside the allowed values")
        self.calls[tool] = self.calls.get(tool, 0) + 1
        if rule.max_calls and self.calls[tool] > rule.max_calls:
            return Decision("deny", "too-many-calls", f"{tool} is limited to {rule.max_calls} calls per session")
        if rule.action == "allow":
            return Decision("allow", "allowed-tool", "")
        if rule.action == "ask":
            return Decision("ask", "always-ask", f"the policy always asks before {tool}")
        return self._guard(rule, args)

    def _guard(self, rule: ToolRule, args: dict[str, Any]) -> Decision:
        if not self.tainted_by:
            return Decision("allow", "nothing-untrusted-read", "")
        source = ", ".join(self.tainted_by)
        if self.policy.mode == "tainted":
            return Decision("ask", "after-untrusted-read", f"the agent has read untrusted content from {source}")
        for name, value in self._targets(rule, args):
            if self._is_known(value):
                continue
            if self.policy.mode == "verified":
                return Decision("ask", "unverified-value",
                                f"{name}={value!r} is not from a trusted source, and the agent has read "
                                f"untrusted content from {source}")
            if appears_in(value, self.untrusted):
                return Decision("ask", "value-from-untrusted",
                                f"{name}={value!r} came from untrusted content ({source})")
        return Decision("allow", "values-ok", "")

    def _targets(self, rule: ToolRule, args: dict[str, Any]) -> Iterator[tuple[str, str]]:
        """Values to check: watched arguments whole, and any link or address in the rest."""
        for name, argument in args.items():
            for value in leaves(argument):
                if rule.watch is None or name in rule.watch:
                    yield name, value
                yield from ((name, pointer) for pointer in pointers(value))

    def _is_known(self, value: str) -> bool:
        return any(fnmatchcase(value, normalize(p)) for p in self.policy.known) or appears_in(value, self.trusted)
