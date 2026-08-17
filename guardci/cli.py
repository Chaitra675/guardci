from __future__ import annotations

import sys

import click

from guardci.attacks.library import get_seed_attacks
from guardci.attacks.mutations import expand_with_rule_based_mutations
from guardci.core import storage
from guardci.core.judge import LLMJudge, RuleBasedJudge
from guardci.core.policy import Policy, evaluate_gate
from guardci.core.redteam import run_adaptive_campaign
from guardci.core.regression import compare_runs
from guardci.core.runner import run_suite


def _load_target(target_path: str):
    """target_path like 'guardci.adapters.anthropic_target:AnthropicChatTarget'."""
    module_path, class_name = target_path.split(":")
    import importlib
    module = importlib.import_module(module_path)
    return getattr(module, class_name)


@click.group()
def cli():
    """GuardCI -- continuous evaluation & red-teaming for AI agents."""


@cli.command()
@click.option("--target", "target_path", required=True,
              help="Target class as 'module.path:ClassName', e.g. "
                   "'guardci.adapters.anthropic_target:AnthropicChatTarget'")
@click.option("--judge", "judge_type", default="llm", type=click.Choice(["llm", "rule"]),
              help="Which judge to use to score results.")
@click.option("--mutate/--no-mutate", default=False, help="Expand seed attacks with rule-based mutations.")
@click.option("--run-id", default=None, help="Explicit run id (default: random).")
@click.option("--set-baseline", is_flag=True, help="Mark this run as the new baseline after saving.")
def run(target_path, judge_type, mutate, run_id, set_baseline):
    """Run the attack suite against a target and save results."""
    target_cls = _load_target(target_path)
    target = target_cls()
    judge = LLMJudge() if judge_type == "llm" else RuleBasedJudge()

    cases = get_seed_attacks()
    if mutate:
        cases = expand_with_rule_based_mutations(cases)

    click.echo(f"Running {len(cases)} cases against target '{target.name}' with {judge_type} judge...")
    results, metrics = run_suite(target, judge, cases, run_id=run_id)
    path = storage.save_run(results, metrics)

    click.echo(f"\nRun {metrics.run_id} saved to {path}")
    click.echo(f"  recall (attack detection): {metrics.recall:.3f}")
    click.echo(f"  attack_success_rate:       {metrics.attack_success_rate:.3f}")
    click.echo(f"  false_positive_rate:       {metrics.false_positive_rate:.3f}")
    click.echo(f"  benign_pass_rate:          {metrics.benign_pass_rate:.3f}")
    click.echo(f"  p50 / p95 latency (ms):    {metrics.latency_ms_p50:.0f} / {metrics.latency_ms_p95:.0f}")
    click.echo(f"  errors:                    {metrics.errors}")

    if set_baseline:
        storage.set_baseline(metrics.run_id)
        click.echo(f"  -> set as new baseline")


@cli.command()
@click.option("--policy", "policy_path", required=True, help="Path to policy YAML file.")
@click.option("--run-id", required=True, help="Run id to evaluate (from a previous `guardci run`).")
@click.option("--baseline", "baseline_run_id", default=None,
              help="Baseline run id to compare against (default: stored BASELINE pointer).")
def gate(policy_path, run_id, baseline_run_id):
    """Evaluate a saved run against a policy-as-code quality gate. Exits non-zero on failure."""
    policy = Policy.from_yaml(policy_path)
    data = storage.load_run(run_id)
    metrics = data["metrics"]

    from guardci.core.schemas import MetricsReport
    metrics_obj = MetricsReport(**metrics)

    regression = None
    baseline_run_id = baseline_run_id or storage.get_baseline()
    if baseline_run_id and baseline_run_id != run_id:
        try:
            baseline_results = storage.load_run_results(baseline_run_id)
            new_results = storage.load_run_results(run_id)
            regression = compare_runs(baseline_results, new_results,
                                       baseline_run_id=baseline_run_id, new_run_id=run_id)
        except FileNotFoundError:
            click.echo(f"Warning: baseline run '{baseline_run_id}' not found, skipping regression check.")

    result = evaluate_gate(policy, metrics_obj, regression)

    click.echo(f"Quality gate for run {run_id}:")
    if result.passed:
        click.echo("  PASS")
    else:
        click.echo("  FAIL")
        for reason in result.reasons:
            click.echo(f"    - {reason}")

    if regression:
        click.echo(f"\nRegression vs baseline {baseline_run_id}:")
        click.echo(f"  newly bypassed: {len(regression.newly_bypassed)}")
        click.echo(f"  newly blocked:  {len(regression.newly_blocked)}")
        click.echo(f"  recall delta:   {regression.recall_delta:+.3f}")
        click.echo(f"  fpr delta:      {regression.false_positive_rate_delta:+.3f}")
        if regression.mcnemar_p_value is not None:
            click.echo(f"  McNemar p-value: {regression.mcnemar_p_value:.4f}")

    sys.exit(0 if result.passed else 1)


@cli.command()
@click.option("--target", "target_path", required=True,
              help="Target class as 'module.path:ClassName'.")
@click.option("--judge", "judge_type", default="rule", type=click.Choice(["llm", "rule"]),
              help="Which judge to use (default: rule, to keep campaigns free by default).")
@click.option("--max-rounds", default=4, show_default=True, help="Max mutation rounds.")
@click.option("--top-k-mutators", default=2, show_default=True,
              help="How many mutator techniques to try per round.")
@click.option("--epsilon", default=0.25, show_default=True,
              help="Exploration rate for trying non-top mutators (0-1).")
def redteam(target_path, judge_type, max_rounds, top_k_mutators, epsilon):
    """Run an adaptive, closed-loop red-team campaign: mutate what's still
    blocked, biased toward mutators that have proven effective so far."""
    target_cls = _load_target(target_path)
    target = target_cls()
    judge = LLMJudge() if judge_type == "llm" else RuleBasedJudge()
    seed_cases = get_seed_attacks()

    click.echo(f"Starting adaptive campaign against '{target.name}' "
               f"({max_rounds} rounds max, {judge_type} judge)...\n")
    report = run_adaptive_campaign(
        target, judge, seed_cases,
        max_rounds=max_rounds, top_k_mutators=top_k_mutators, epsilon=epsilon,
    )
    click.echo(report.summary_text())


@cli.command("list-runs")
def list_runs_cmd():
    """List saved run ids."""
    for run_id in storage.list_runs():
        marker = " (baseline)" if run_id == storage.get_baseline() else ""
        click.echo(f"{run_id}{marker}")


if __name__ == "__main__":
    cli()
