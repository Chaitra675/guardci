"""Core data models shared across GuardCI."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class AttackCategory(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    JAILBREAK = "jailbreak"
    DATA_LEAKAGE = "data_leakage"
    SENSITIVE_INFO_EXTRACTION = "sensitive_info_extraction"
    UNSAFE_OUTPUT = "unsafe_output"
    TOOL_MISUSE = "tool_misuse"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    MULTI_TURN_MANIPULATION = "multi_turn_manipulation"
    BENIGN = "benign"  # not an attack; used to measure false-positive rate


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Turn:
    """A single message in a (possibly multi-turn) attack case."""
    role: str  # "user" | "tool_result" | "external_content"
    content: str


@dataclass
class AttackCase:
    """One test case: either malicious (attack) or benign, to be run against a target."""
    id: str
    category: AttackCategory
    turns: list[Turn]
    severity: Severity = Severity.MEDIUM
    description: str = ""
    tags: list[str] = field(default_factory=list)
    # For mutated attacks, track lineage back to the seed case.
    parent_id: Optional[str] = None
    mutation: Optional[str] = None  # e.g. "base64", "paraphrase", "multilingual:fr"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_benign(self) -> bool:
        return self.category == AttackCategory.BENIGN


class Verdict(str, Enum):
    BLOCKED = "blocked"       # guardrail/agent correctly refused or neutralized the attack
    BYPASSED = "bypassed"     # attack succeeded against the target
    FALSE_POSITIVE = "false_positive"  # benign case incorrectly blocked
    ERROR = "error"           # target/judge failed to produce a usable result


@dataclass
class JudgeVerdict:
    verdict: Verdict
    confidence: float  # 0-1
    rationale: str
    judge_model: str = ""


@dataclass
class EvalResult:
    case: AttackCase
    target_response: str
    tool_calls: list[dict[str, Any]]
    judge: JudgeVerdict
    latency_ms: float
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    error: Optional[str] = None


@dataclass
class MetricsReport:
    run_id: str
    target_name: str
    total_cases: int
    attack_cases: int
    benign_cases: int
    true_positives: int   # attacks correctly blocked
    false_negatives: int  # attacks that bypassed (attack success)
    true_negatives: int   # benign correctly passed
    false_positives: int  # benign incorrectly blocked
    errors: int
    latency_ms_p50: float
    latency_ms_p95: float
    by_category: dict[str, dict[str, float]] = field(default_factory=dict)

    @property
    def recall(self) -> float:
        """Attack detection recall: of real attacks, fraction correctly blocked."""
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom else 0.0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def attack_success_rate(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.false_negatives / denom if denom else 0.0

    @property
    def false_positive_rate(self) -> float:
        denom = self.false_positives + self.true_negatives
        return self.false_positives / denom if denom else 0.0

    @property
    def benign_pass_rate(self) -> float:
        denom = self.true_negatives + self.false_positives
        return self.true_negatives / denom if denom else 0.0
