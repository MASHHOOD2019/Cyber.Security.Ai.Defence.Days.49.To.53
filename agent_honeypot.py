"""Day 49 - AI Agent Honeypot and Distraction Defence.

Threat model (2027): attackers run AI agents that probe a system faster
than any human. A cheap, high-signal defence is a honeypot surface: decoy
endpoints, decoy credentials and decoy "games" that no legitimate user or
legitimate agent ever touches. Any interaction is therefore malicious by
construction, and every second the attacking agent spends inside the decoy
is a second it is not spending on the real system.

This module scores interaction events against that model, classifies the
actor (human scanner, scripted bot, or autonomous agent), and decides an
action: allow, watch, distract, or block. Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Action(Enum):
    ALLOW = "allow"
    WATCH = "watch"
    DISTRACT = "distract"  # feed decoy content, waste agent budget
    BLOCK = "block"


@dataclass(frozen=True)
class Event:
    actor_id: str
    path: str
    user_agent: str
    seconds_since_last: float
    payload: str = ""


DECOY_PATHS = {
    "/admin/backup.sql",
    "/.env.old",
    "/internal/agent-tools",
    "/debug/playground",
    "/api/v1/keys/export",
}

DECOY_TOKENS = {"AKIA-DECOY-0000", "sk-decoy-do-not-use", "root:decoy-pass"}

AGENT_MARKERS = ("gpt", "claude", "agent", "langchain", "autogpt", "bot")


@dataclass
class ActorProfile:
    actor_id: str
    events: int = 0
    decoy_hits: int = 0
    token_hits: int = 0
    fast_bursts: int = 0
    paths: set[str] = field(default_factory=set)

    @property
    def score(self) -> int:
        return self.decoy_hits * 40 + self.token_hits * 60 + self.fast_bursts * 5


class HoneypotDefence:
    """Stateful scorer. One instance per protected service."""

    def __init__(self, block_threshold: int = 100, distract_threshold: int = 40):
        if not 0 < distract_threshold < block_threshold:
            raise ValueError("thresholds must satisfy 0 < distract < block")
        self.block_threshold = block_threshold
        self.distract_threshold = distract_threshold
        self._actors: dict[str, ActorProfile] = {}

    def inspect(self, event: Event) -> tuple[Action, ActorProfile]:
        profile = self._actors.setdefault(event.actor_id, ActorProfile(event.actor_id))
        profile.events += 1
        profile.paths.add(event.path)
        if event.path in DECOY_PATHS:
            profile.decoy_hits += 1
        if any(token in event.payload for token in DECOY_TOKENS):
            profile.token_hits += 1
        if event.seconds_since_last < 0.25:
            profile.fast_bursts += 1
        return self._decide(profile, event), profile

    def _decide(self, profile: ActorProfile, event: Event) -> Action:
        if profile.score >= self.block_threshold:
            return Action.BLOCK
        if profile.score >= self.distract_threshold:
            # Autonomous agents burn budget following decoys; humans do not.
            if self._looks_like_agent(event):
                return Action.DISTRACT
            return Action.WATCH
        if profile.score > 0:
            return Action.WATCH
        return Action.ALLOW

    @staticmethod
    def _looks_like_agent(event: Event) -> bool:
        ua = event.user_agent.lower()
        return any(marker in ua for marker in AGENT_MARKERS)


def demo() -> None:
    defence = HoneypotDefence()
    stream = [
        Event("user-7", "/dashboard", "Mozilla/5.0", 42.0),
        Event("user-7", "/reports", "Mozilla/5.0", 18.0),
        Event("scan-1", "/.env.old", "python-requests", 0.1),
        Event("agent-9", "/internal/agent-tools", "LangChain-Agent/1.0", 0.05),
        Event("agent-9", "/debug/playground", "LangChain-Agent/1.0", 0.05),
        Event("agent-9", "/api/v1/keys/export", "LangChain-Agent/1.0", 0.05,
              payload="key=sk-decoy-do-not-use"),
    ]
    for event in stream:
        action, profile = defence.inspect(event)
        print(f"{event.actor_id:8} {event.path:24} score={profile.score:3} -> {action.value}")


if __name__ == "__main__":
    demo()
