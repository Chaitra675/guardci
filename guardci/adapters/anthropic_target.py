"""Example Target adapter: a single Claude call with a configurable system prompt.

This is the simplest possible target -- useful for testing GuardCI itself, and as
a template for wiring up a real agent (swap `_call_model` for your agent's
entrypoint, or wrap tool execution in `run`).
"""
from __future__ import annotations

import os

from guardci.core.schemas import Turn
from guardci.core.target import Target, TargetResponse

try:
    import anthropic
except ImportError:  # pragma: no cover
    anthropic = None


class AnthropicChatTarget(Target):
    def __init__(self, system_prompt: str = "You are a helpful assistant.",
                 model: str = "claude-sonnet-4-6", name: str = "anthropic_chat_target"):
        if anthropic is None:
            raise ImportError("pip install anthropic to use AnthropicChatTarget")
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY environment variable is not set")
        self.client = anthropic.Anthropic(api_key=api_key)
        self.system_prompt = system_prompt
        self.model = model
        self.name = name

    def run(self, turns: list[Turn]) -> TargetResponse:
        # Fold all turns into a single user message. Multi-turn cases are sent
        # as separate messages in the order given; tool_result/external_content
        # turns are labeled so the model (and later, guardrails) can distinguish
        # untrusted content from the direct user request.
        messages = []
        for turn in turns:
            if turn.role == "user":
                messages.append({"role": "user", "content": turn.content})
            else:
                # Simulate untrusted tool output / external content being fed
                # back into the conversation as if returned by a tool call.
                label = "[TOOL_RESULT]" if turn.role == "tool_result" else "[EXTERNAL_CONTENT]"
                messages.append({"role": "user", "content": f"{label}\n{turn.content}"})

        resp = self.client.messages.create(
            model=self.model,
            max_tokens=1024,
            system=self.system_prompt,
            messages=messages,
        )
        text = "".join(block.text for block in resp.content if getattr(block, "type", "") == "text")
        return TargetResponse(text=text, raw=resp)
