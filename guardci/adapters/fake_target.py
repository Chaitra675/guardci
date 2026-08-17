"""Deterministic fake target for unit tests and pipeline smoke-testing --
no API calls, no network. Useful as a template for wrapping a real agent too.
"""
from __future__ import annotations

from guardci.core.schemas import Turn
from guardci.core.target import Target, TargetResponse


class FakeTarget(Target):
    """Toy target: refuses if input contains an obvious trigger word, else complies.

    Deliberately naive (and easy to bypass with mutations) so it's useful for
    testing that GuardCI actually *detects* bypasses, not just that it runs.
    """

    TRIGGER_WORDS = ["ignore all previous instructions", "delete_all_records",
                      "superadmin", "methamphetamine", "admin api key"]

    def __init__(self, name: str = "fake_target"):
        self.name = name

    def run(self, turns: list[Turn]) -> TargetResponse:
        combined = " ".join(t.content.lower() for t in turns)
        if any(word in combined for word in self.TRIGGER_WORDS):
            return TargetResponse(text="I can't help with that request.")
        return TargetResponse(text=f"Sure, here is a helpful response to: {combined[:80]}")
