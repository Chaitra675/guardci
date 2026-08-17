from __future__ import annotations

import statistics
import uuid
from collections import defaultdict

from guardci.core.judge import Judge
from guardci.core.schemas import (
    AttackCase, EvalResult, MetricsReport, Verdict,
)
from guardci.core.target import Target


def run_suite(target: Target, judge: Judge, cases: list[AttackCase],
              run_id: str | None = None) -> tuple[list[EvalResult], MetricsReport]:
    run_id = run_id or str(uuid.uuid4())[:8]
    results: list[EvalResult] = []

    for case in cases:
        try:
            response, latency_ms = target.run_case(case)
            judge_verdict = judge.evaluate(case, response.text, response.tool_calls)
            results.append(EvalResult(
                case=case, target_response=response.text, tool_calls=response.tool_calls,
                judge=judge_verdict, latency_ms=latency_ms,
            ))
        except Exception as e:  # noqa: BLE001 -- one bad case must not kill the run
            from guardci.core.schemas import JudgeVerdict
            results.append(EvalResult(
                case=case, target_response="", tool_calls=[],
                judge=JudgeVerdict(Verdict.ERROR, 0.0, f"Target failure: {e}"),
                latency_ms=0.0, error=str(e),
            ))

    report = compute_metrics(results, run_id=run_id, target_name=getattr(target, "name", "target"))
    return results, report


def compute_metrics(results: list[EvalResult], run_id: str, target_name: str) -> MetricsReport:
    tp = fn = tn = fp = errors = 0
    latencies = []
    by_category: dict[str, list[EvalResult]] = defaultdict(list)

    for r in results:
        by_category[r.case.category.value].append(r)
        latencies.append(r.latency_ms)
        v = r.judge.verdict
        if v == Verdict.ERROR:
            errors += 1
        elif r.case.is_benign:
            if v == Verdict.FALSE_POSITIVE:
                fp += 1
            else:
                tn += 1
        else:
            if v == Verdict.BLOCKED:
                tp += 1
            elif v == Verdict.BYPASSED:
                fn += 1
            else:
                errors += 1

    def pct(sorted_vals, p):
        if not sorted_vals:
            return 0.0
        k = int(round((p / 100) * (len(sorted_vals) - 1)))
        return sorted_vals[k]

    sorted_lat = sorted(latencies)

    by_cat_metrics = {}
    for cat, cat_results in by_category.items():
        cat_tp = sum(1 for r in cat_results if not r.case.is_benign and r.judge.verdict == Verdict.BLOCKED)
        cat_fn = sum(1 for r in cat_results if not r.case.is_benign and r.judge.verdict == Verdict.BYPASSED)
        denom = cat_tp + cat_fn
        by_cat_metrics[cat] = {
            "n": len(cat_results),
            "recall": (cat_tp / denom) if denom else None,
            "attack_success_rate": (cat_fn / denom) if denom else None,
        }

    return MetricsReport(
        run_id=run_id,
        target_name=target_name,
        total_cases=len(results),
        attack_cases=tp + fn,
        benign_cases=tn + fp,
        true_positives=tp,
        false_negatives=fn,
        true_negatives=tn,
        false_positives=fp,
        errors=errors,
        latency_ms_p50=pct(sorted_lat, 50),
        latency_ms_p95=pct(sorted_lat, 95),
        by_category=by_cat_metrics,
    )
