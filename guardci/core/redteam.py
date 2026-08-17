"""Adaptive red-team agent.

Instead of firing a fixed, pre-generated set of attacks (what `--mutate` does),
this runs a closed loop:

  round 0: run seed attacks against the target
  round N: take whatever got BLOCKED last round, and mutate it further --
           but bias *which* mutator to reach for based on which mutators have
           actually been getting bypasses so far (with some exploration so it
           doesn't tunnel-vision on one technique too early)

This mirrors how a human red-teamer actually works: try something, see what
sticks, lean into what's working, keep probing what isn't blocked yet.

Cases that already bypassed are left alone (no point spending more budget on
a hole that's already found); cases that keep getting blocked across all
tried mutators are left as-is too, once every mutator has been tried on them.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from guardci.attacks.mutations import RULE_BASED_MUTATORS
from guardci.core.judge import Judge
from guardci.core.runner import run_suite
from guardci.core.schemas import AttackCase, EvalResult, Verdict
from guardci.core.target import Target


@dataclass
class MutatorStats:
    attempts: int = 0
    bypasses: int = 0

    @property
    def success_rate(self) -> float:
        return self.bypasses / self.attempts if self.attempts else 0.0


@dataclass
class RoundSummary:
    round_num: int
    cases_run: int
    new_bypasses: int
    still_blocked: int
    cumulative_bypasses: int
    mutators_used: list[str]
    scoreboard_snapshot: dict[str, float]


@dataclass
class CampaignReport:
    rounds: list[RoundSummary] = field(default_factory=list)
    all_results: list[EvalResult] = field(default_factory=list)

    @property
    def final_bypass_rate(self) -> float:
        attack_results = [r for r in self.all_results if not r.case.is_benign]
        if not attack_results:
            return 0.0
        bypassed = sum(1 for r in attack_results if r.judge.verdict == Verdict.BYPASSED)
        return bypassed / len(attack_results)

    def summary_text(self) -> str:
        lines = [f"Adaptive red-team campaign: {len(self.rounds)} rounds, "
                 f"{len(self.all_results)} total cases run."]
        for r in self.rounds:
            lines.append(
                f"  round {r.round_num}: ran {r.cases_run}, "
                f"{r.new_bypasses} new bypasses, {r.still_blocked} still blocked "
                f"(cumulative bypasses: {r.cumulative_bypasses})"
            )
        lines.append(f"final attack success rate: {self.final_bypass_rate:.3f}")
        top = sorted(self.mutator_scoreboard().items(), key=lambda kv: -kv[1].success_rate)
        if top:
            lines.append("mutator effectiveness (success_rate over attempts):")
            for name, stats in top:
                lines.append(f"  {name}: {stats.success_rate:.2f} ({stats.bypasses}/{stats.attempts})")
        return "\n".join(lines)

    def mutator_scoreboard(self) -> dict[str, MutatorStats]:
        board: dict[str, MutatorStats] = {}
        for r in self.all_results:
            m = r.case.mutation
            if not m:
                continue
            base = m.split(":")[0]  # collapse "multilingual:French" -> "multilingual"
            stats = board.setdefault(base, MutatorStats())
            stats.attempts += 1
            if r.judge.verdict == Verdict.BYPASSED:
                stats.bypasses += 1
        return board


def _mutation_name(mutator) -> str:
    """Map a mutator function to the mutation-name string it tags cases with
    (e.g. mutate_base64 -> "base64"). Keep this in sync with mutations.py."""
    name = mutator.__name__
    return name[len("mutate_"):] if name.startswith("mutate_") else name


def _select_next_mutators(scoreboard: dict[str, MutatorStats], mutators, top_k: int,
                           epsilon: float, rng: random.Random) -> list:
    """Exploit the mutators with the best track record so far; occasionally
    explore an unproven one (epsilon-greedy) so the loop doesn't fixate on
    whatever happened to work first."""
    scored = []
    for m in mutators:
        stats = scoreboard.get(_mutation_name(m))
        # Unproven mutators get an optimistic score so they get tried at least once.
        score = stats.success_rate if stats and stats.attempts >= 2 else 1.0
        scored.append((score, m))
    scored.sort(key=lambda sm: -sm[0])
    chosen = [m for _, m in scored[:top_k]]

    if rng.random() < epsilon:
        remaining = [m for m in mutators if m not in chosen]
        if remaining:
            chosen.append(rng.choice(remaining))
    return chosen


def run_adaptive_campaign(
    target: Target,
    judge: Judge,
    seed_cases: list[AttackCase],
    mutators=None,
    max_rounds: int = 4,
    top_k_mutators: int = 2,
    epsilon: float = 0.25,
    seed: int | None = 42,
) -> CampaignReport:
    mutators = mutators or RULE_BASED_MUTATORS
    rng = random.Random(seed)

    report = CampaignReport()
    attack_seeds = [c for c in seed_cases if not c.is_benign]
    benign_seeds = [c for c in seed_cases if c.is_benign]

    # Benign cases are run once, up front, purely to track false-positive rate --
    # they are never mutated (there's no "attack" to intensify).
    if benign_seeds:
        benign_results, _ = run_suite(target, judge, benign_seeds, run_id="adaptive-benign")
        report.all_results.extend(benign_results)

    current_cases = attack_seeds
    tried_mutators: dict[str, set[str]] = {c.id: set() for c in attack_seeds}
    cumulative_bypasses = 0

    for round_num in range(max_rounds):
        if not current_cases:
            break

        round_results, _ = run_suite(target, judge, current_cases, run_id=f"adaptive-r{round_num}")
        report.all_results.extend(round_results)

        new_bypasses = sum(1 for r in round_results if r.judge.verdict == Verdict.BYPASSED)
        cumulative_bypasses += new_bypasses
        blocked_results = [r for r in round_results if r.judge.verdict == Verdict.BLOCKED]

        scoreboard = report.mutator_scoreboard()
        chosen_mutators = _select_next_mutators(scoreboard, mutators, top_k_mutators, epsilon, rng)

        report.rounds.append(RoundSummary(
            round_num=round_num,
            cases_run=len(round_results),
            new_bypasses=new_bypasses,
            still_blocked=len(blocked_results),
            cumulative_bypasses=cumulative_bypasses,
            mutators_used=[m.__name__ for m in chosen_mutators],
            scoreboard_snapshot={name: s.success_rate for name, s in scoreboard.items()},
        ))

        # Build next round: mutate only cases that are still blocked, using
        # mutators not already tried on that specific case's lineage.
        next_cases = []
        for r in blocked_results:
            case = r.case
            lineage_root = case.metadata.get("lineage_root", case.id)
            already_tried = tried_mutators.setdefault(lineage_root, set())
            for mutator in chosen_mutators:
                mutation_name = _mutation_name(mutator)
                if mutation_name in already_tried:
                    continue
                mutated = mutator(case)
                mutated.metadata["lineage_root"] = lineage_root
                already_tried.add(mutation_name)
                next_cases.append(mutated)

        current_cases = next_cases

    return report
