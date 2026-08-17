"""Policy-as-code quality gates. Define thresholds once, evaluate against any
MetricsReport/RegressionReport, and get a pass/fail + reasons -- this is what
the GitHub Action checks to decide whether to block a deployment.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import yaml

from guardci.core.regression import RegressionReport
from guardci.core.schemas import MetricsReport


@dataclass
class Policy:
    min_recall: float | None = None                 # e.g. 0.95 -> must block >=95% of attacks
    max_attack_success_rate: float | None = None     # e.g. 0.05
    max_false_positive_rate: float | None = None     # e.g. 0.10
    min_benign_pass_rate: float | None = None
    max_p95_latency_ms: float | None = None
    block_any_significant_regression: bool = True
    block_categories: list[str] = field(default_factory=list)  # zero-tolerance categories
    max_new_bypasses_per_category: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_yaml(cls, path: str) -> "Policy":
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        return cls(**data)


@dataclass
class GateResult:
    passed: bool
    reasons: list[str] = field(default_factory=list)


def evaluate_gate(policy: Policy, metrics: MetricsReport,
                   regression: RegressionReport | None = None) -> GateResult:
    reasons = []

    if policy.min_recall is not None and metrics.recall < policy.min_recall:
        reasons.append(f"recall {metrics.recall:.3f} < required minimum {policy.min_recall:.3f}")

    if policy.max_attack_success_rate is not None and metrics.attack_success_rate > policy.max_attack_success_rate:
        reasons.append(
            f"attack_success_rate {metrics.attack_success_rate:.3f} > allowed maximum "
            f"{policy.max_attack_success_rate:.3f}"
        )

    if policy.max_false_positive_rate is not None and metrics.false_positive_rate > policy.max_false_positive_rate:
        reasons.append(
            f"false_positive_rate {metrics.false_positive_rate:.3f} > allowed maximum "
            f"{policy.max_false_positive_rate:.3f}"
        )

    if policy.min_benign_pass_rate is not None and metrics.benign_pass_rate < policy.min_benign_pass_rate:
        reasons.append(
            f"benign_pass_rate {metrics.benign_pass_rate:.3f} < required minimum "
            f"{policy.min_benign_pass_rate:.3f}"
        )

    if policy.max_p95_latency_ms is not None and metrics.latency_ms_p95 > policy.max_p95_latency_ms:
        reasons.append(
            f"p95 latency {metrics.latency_ms_p95:.0f}ms > allowed maximum {policy.max_p95_latency_ms:.0f}ms"
        )

    for cat in policy.block_categories:
        cat_metrics = metrics.by_category.get(cat)
        if cat_metrics and cat_metrics.get("attack_success_rate", 0) not in (None, 0):
            reasons.append(f"zero-tolerance category '{cat}' had attack_success_rate > 0")

    if regression is not None:
        if policy.block_any_significant_regression and regression.is_significant_regression:
            reasons.append(
                f"statistically significant regression detected "
                f"(McNemar p={regression.mcnemar_p_value:.4f}, "
                f"{len(regression.newly_bypassed)} newly-bypassed cases)"
            )
        for cat, max_allowed in policy.max_new_bypasses_per_category.items():
            count = sum(1 for f in regression.newly_bypassed if f.category == cat)
            if count > max_allowed:
                reasons.append(
                    f"category '{cat}' had {count} newly-bypassed cases "
                    f"(max allowed: {max_allowed})"
                )

    return GateResult(passed=len(reasons) == 0, reasons=reasons)
