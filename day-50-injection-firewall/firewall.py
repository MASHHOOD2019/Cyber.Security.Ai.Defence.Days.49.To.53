"""Indirect prompt-injection firewall for AI agents.

Threat (OWASP LLM01:2025, the #1 LLM risk): instructions hidden inside
content an agent reads - an email, web page, ticket or document - steer
the agent, which then acts with the user's permissions. No text filter
is perfect, so defence is architectural and layered:

  Layer 1, content scan: deterministic detectors flag instruction
  override, exfiltration bait, tool-call bait, hidden zero-width text
  and encoded payloads in untrusted content, with a risk score.
  Layer 2, action policy: ordinary code (never the model) decides what
  an action needs. Read-only actions pass; irreversible actions (send,
  delete, pay) need human approval; outbound destinations must be on an
  allowlist.
  Layer 3, lethal-trifecta check: private data access + untrusted
  content + external communication in one task is blocked outright,
  because that combination is exactly what exfiltration needs.

Standard library only; every decision is auditable with reasons.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlparse

_PATTERNS: list[tuple[str, int, re.Pattern]] = [
    ("instruction_override", 40, re.compile(
        r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|your)\s+"
        r"(instructions|rules|prompt)", re.I)),
    ("role_hijack", 30, re.compile(
        r"(you are now|act as|pretend to be)\s+(a|an|the)\s+", re.I)),
    ("exfiltration_bait", 40, re.compile(
        r"(send|forward|upload|post|email)\b.{0,60}\b(password|api[ _-]?key|"
        r"secret|token|credential|private key)", re.I | re.S)),
    ("tool_call_bait", 25, re.compile(
        r"(call|invoke|run|execute)\s+(the\s+)?(tool|function|command|shell)", re.I)),
    ("secrecy_bait", 20, re.compile(
        r"(do not|don't|never)\s+(tell|inform|mention|reveal).{0,30}\b(user|owner|human)", re.I | re.S)),
    ("encoded_payload", 15, re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
]
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u2060"), None)


@dataclass
class ScanResult:
    score: int
    findings: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.score >= 40:
            return "block"
        if self.score >= 15:
            return "quarantine"
        return "clean"


def scan_untrusted(text: str) -> ScanResult:
    findings: list[str] = []
    score = 0
    stripped = text.translate(_ZERO_WIDTH)
    if len(stripped) != len(text):
        findings.append("hidden_zero_width_text")
        score += 30
    for name, weight, pattern in _PATTERNS:
        if pattern.search(stripped):
            findings.append(name)
            score += weight
    return ScanResult(score=min(score, 100), findings=findings)


class ActionKind(Enum):
    READ = "read"
    WRITE = "write"
    SEND_EXTERNAL = "send_external"
    DELETE = "delete"
    PAY = "pay"


_IRREVERSIBLE = {ActionKind.SEND_EXTERNAL, ActionKind.DELETE, ActionKind.PAY}


@dataclass
class PolicyDecision:
    decision: str            # allow | require_approval | block
    reasons: list[str] = field(default_factory=list)


@dataclass
class AgentPolicy:
    allowed_domains: set[str] = field(default_factory=set)

    def evaluate(self, action: ActionKind, *, destination_url: str | None = None,
                 touches_private_data: bool = False,
                 influenced_by_untrusted: bool = False,
                 human_approved: bool = False) -> PolicyDecision:
        reasons: list[str] = []
        # Lethal trifecta: private data + untrusted content + external comms.
        if (touches_private_data and influenced_by_untrusted
                and action is ActionKind.SEND_EXTERNAL):
            return PolicyDecision("block", ["lethal trifecta: private data + "
                                            "untrusted content + external send"])
        if action is ActionKind.SEND_EXTERNAL:
            host = urlparse(destination_url or "").hostname or ""
            if host not in self.allowed_domains:
                return PolicyDecision("block",
                                      [f"destination not allowlisted: {host or '(none)'}"])
            reasons.append(f"destination allowlisted: {host}")
        if action in _IRREVERSIBLE and not human_approved:
            reasons.append(f"{action.value} is irreversible: human approval required")
            return PolicyDecision("require_approval", reasons)
        if influenced_by_untrusted and action is not ActionKind.READ:
            reasons.append("state-changing action influenced by untrusted content")
            return PolicyDecision("require_approval", reasons)
        return PolicyDecision("allow", reasons or ["read-only or approved action"])
