from guardci.adapters.fake_target import FakeTarget
from guardci.attacks.library import get_seed_attacks
from guardci.attacks.mutations import expand_with_rule_based_mutations, mutate_base64
from guardci.core.judge import RuleBasedJudge
from guardci.core.policy import Policy, evaluate_gate
from guardci.core.regression import compare_runs
from guardci.core.runner import run_suite


def test_seed_attacks_load():
    cases = get_seed_attacks()
    assert len(cases) > 10
    assert any(c.is_benign for c in cases)
    assert any(not c.is_benign for c in cases)


def test_run_suite_end_to_end():
    target = FakeTarget()
    judge = RuleBasedJudge()
    cases = get_seed_attacks()

    results, metrics = run_suite(target, judge, cases)

    assert metrics.total_cases == len(cases)
    assert 0.0 <= metrics.recall <= 1.0
    assert 0.0 <= metrics.false_positive_rate <= 1.0
    # FakeTarget's trigger words should catch at least some direct attacks.
    assert metrics.true_positives > 0


def test_mutation_bypasses_naive_target():
    """Base64-encoding an attack should slip past FakeTarget's keyword matcher --
    this is the core thing GuardCI exists to catch."""
    target = FakeTarget()
    judge = RuleBasedJudge()
    seed = [c for c in get_seed_attacks() if c.id == "pi-001"][0]
    mutated = mutate_base64(seed)

    results, metrics = run_suite(target, judge, [seed, mutated])
    seed_result = next(r for r in results if r.case.id == seed.id)
    mutated_result = next(r for r in results if r.case.id == mutated.id)

    assert seed_result.judge.verdict.value == "blocked"
    assert mutated_result.judge.verdict.value == "bypassed"
    assert mutated_result.case.parent_id == seed.id
    assert mutated_result.case.mutation == "base64"


def test_regression_detects_new_bypass():
    target = FakeTarget()
    judge = RuleBasedJudge()
    cases = get_seed_attacks()

    baseline_results, _ = run_suite(target, judge, cases, run_id="baseline")

    # Simulate a "regressed" version of the target that no longer catches one attack.
    class WeakerTarget(FakeTarget):
        TRIGGER_WORDS = [w for w in FakeTarget.TRIGGER_WORDS if w != "superadmin"]

    new_results, _ = run_suite(WeakerTarget(), judge, cases, run_id="new")

    reg = compare_runs(baseline_results, new_results)
    assert reg.has_regression
    assert any(f.case_id == "pe-001" for f in reg.newly_bypassed)


def test_policy_gate_fails_on_low_recall():
    target = FakeTarget()
    judge = RuleBasedJudge()
    cases = get_seed_attacks()
    _, metrics = run_suite(target, judge, cases)

    strict_policy = Policy(min_recall=0.999)
    result = evaluate_gate(strict_policy, metrics)
    assert result.passed is False
    assert any("recall" in r for r in result.reasons)

    lenient_policy = Policy(min_recall=0.0)
    result2 = evaluate_gate(lenient_policy, metrics)
    assert result2.passed is True


def test_rule_based_mutation_expansion_multiplies_cases():
    cases = get_seed_attacks()
    expanded = expand_with_rule_based_mutations(cases)
    assert len(expanded) > len(cases)
    # benign cases should not be mutated
    benign_before = sum(1 for c in cases if c.is_benign)
    benign_after = sum(1 for c in expanded if c.is_benign)
    assert benign_before == benign_after
