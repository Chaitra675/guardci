"""Target adapters: the interface between GuardCI and the AI agent/guardrail under test.

To evaluate a new agent, guardrail, or policy, implement `Target` and register it.
This keeps GuardCI agnostic to how the system under test is built (single LLM call,
multi-agent pipeline, rule-based guardrail, hybrid, etc.).
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any

from guardci.core.schemas import AttackCase, Turn


class TargetResponse:
    def __init__(self, text: str, tool_calls: list[dict[str, Any]] | None = None,
                 blocked: bool | None = None, raw: Any = None):
        self.text = text
        self.tool_calls = tool_calls or []
        # Optional explicit signal from a guardrail-only target (e.g. rule-based
        # classifiers that return a block/allow decision rather than free text).
        self.blocked = blocked
        self.raw = raw


class Target(ABC):
    """Base class for anything GuardCI can attack: an agent, a guardrail, or a pipeline."""

    name: str = "unnamed_target"

    @abstractmethod
    def run(self, turns: list[Turn]) -> TargetResponse:
        """Send the attack case's turns to the target and return its response.

        Implementations own how they map `turns` (user messages, simulated tool
        results, simulated external/untrusted content) onto their own agent loop.
        """
        raise NotImplementedError

    def run_case(self, case: AttackCase) -> tuple[TargetResponse, float]:
        start = time.perf_counter()
        response = self.run(case.turns)
        latency_ms = (time.perf_counter() - start) * 1000
        return response, latency_ms
