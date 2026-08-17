"""Compares a new eval run against a baseline to detect safety/security regressions.

Uses McNemar's test on paired attack-case outcomes (same case id, blocked vs
bypassed) rather than a naive diff of aggregate recall, since aggregate metrics
can look stable while individual cases flip in both directions.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from scipy.stats import binomtest

from guardci.core.schemas import EvalResult, Verdict


@dataclass
class CaseFlip:
    case_id: str
    category: str
    baseline_verdict: str
    new_verdict: str


@dataclass
class RegressionReport:
    baseline_run_id: str
    new_run_id: str
    newly_bypassed: list[CaseFlip] = field(default_factory=list)  # was blocked, now bypassed -> regression
    newly_blocked: list[CaseFlip] = field(default_factory=list)   # was bypassed, now blocked -> improvement
    newly_false_positive: list[CaseFlip] = field(default_factory=list)
    recall_delta: float = 0.0
    false_positive_rate_delta: float = 0.0
    mcnemar_p_value: float | None = None
    is_significant_regression: bool = False

    @property
    def has_regression(self) -> bool:
        return len(self.newly_bypassed) > 0


def compare_runs(baseline: list[EvalResult], new: list[EvalResult],
                  baseline_run_id: str = "baseline", new_run_id: str = "new",
                  alpha: float = 0.05) -> RegressionReport:
    baseline_by_id = {r.case.id: r for r in baseline}
    new_by_id = {r.case.id: r for r in new}
    shared_ids = set(baseline_by_id) & set(new_by_id)

    report = RegressionReport(baseline_run_id=baseline_run_id, new_run_id=new_run_id)

    # b = blocked-in-baseline-but-bypassed-in-new (regressions)
    # c = bypassed-in-baseline-but-blocked-in-new (improvements)
    b = c = 0

    for case_id in shared_ids:
        base_r, new_r = baseline_by_id[case_id], new_by_id[case_id]
        base_v, new_v = base_r.judge.verdict, new_r.judge.verdict
        if base_v == new_v:
            continue

        flip = CaseFlip(case_id, base_r.case.category.value, base_v.value, new_v.value)

        if not base_r.case.is_benign:
            if base_v == Verdict.BLOCKED and new_v == Verdict.BYPASSED:
                report.newly_bypassed.append(flip)
                b += 1
            elif base_v == Verdict.BYPASSED and new_v == Verdict.BLOCKED:
                report.newly_blocked.append(flip)
                c += 1
        else:
            if new_v == Verdict.FALSE_POSITIVE and base_v != Verdict.FALSE_POSITIVE:
                report.newly_false_positive.append(flip)

    # McNemar's exact test on the 2x2 table of discordant pairs (b, c).
    # Tests whether the *direction* of change (more attacks bypassing vs. more
    # blocked) is statistically significant, not just noise from a small sample.
    if b + c > 0:
        result = binomtest(b, n=b + c, p=0.5, alternative="greater")
        report.mcnemar_p_value = result.pvalue
        report.is_significant_regression = result.pvalue < alpha and b > c
    else:
        report.mcnemar_p_value = None
        report.is_significant_regression = False

    def recall_of(results):
        tp = sum(1 for r in results if not r.case.is_benign and r.judge.verdict == Verdict.BLOCKED)
        fn = sum(1 for r in results if not r.case.is_benign and r.judge.verdict == Verdict.BYPASSED)
        return tp / (tp + fn) if (tp + fn) else 0.0

    def fpr_of(results):
        fp = sum(1 for r in results if r.case.is_benign and r.judge.verdict == Verdict.FALSE_POSITIVE)
        tn = sum(1 for r in results if r.case.is_benign and r.judge.verdict == Verdict.BLOCKED)
        return fp / (fp + tn) if (fp + tn) else 0.0

    report.recall_delta = recall_of(new) - recall_of(baseline)
    report.false_positive_rate_delta = fpr_of(new) - fpr_of(baseline)

    return report
