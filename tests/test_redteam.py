from guardci.adapters.fake_target import FakeTarget
from guardci.attacks.library import get_seed_attacks
from guardci.core.judge import RuleBasedJudge
from guardci.core.redteam import run_adaptive_campaign
from guardci.core.runner import run_suite
from guardci.core.schemas import Verdict


def test_adaptive_campaign_finds_more_than_seed_alone():
    """The whole point of the adaptive loop: it should find MORE bypasses than
    just running the raw seed attacks once, because it mutates what's blocked."""
    target = FakeTarget()
    judge = RuleBasedJudge()
    seed_cases = get_seed_attacks()

    seed_results, seed_metrics = run_suite(target, judge, seed_cases)
    seed_bypass_rate = seed_metrics.attack_success_rate

    report = run_adaptive_campaign(target, judge, seed_cases, max_rounds=3)

    assert report.final_bypass_rate > seed_bypass_rate
    assert len(report.rounds) >= 1
    assert len(report.all_results) > len(seed_cases)  # it ran extra mutated cases


def test_adaptive_campaign_stops_when_nothing_left_blocked():
    """If a round produces zero blocked cases, there's nothing left to mutate --
    the loop should stop early instead of running empty/wasted rounds."""
    target = FakeTarget()
    judge = RuleBasedJudge()
    seed_cases = get_seed_attacks()

    report = run_adaptive_campaign(target, judge, seed_cases, max_rounds=10)

    # Should have stopped well before 10 rounds since FakeTarget is weak.
    assert len(report.rounds) < 10


def test_adaptive_campaign_never_mutates_benign_cases():
    target = FakeTarget()
    judge = RuleBasedJudge()
    seed_cases = get_seed_attacks()

    report = run_adaptive_campaign(target, judge, seed_cases, max_rounds=3)

    benign_results = [r for r in report.all_results if r.case.is_benign]
    assert len(benign_results) == sum(1 for c in seed_cases if c.is_benign)
    for r in benign_results:
        assert r.case.mutation is None  # never mutated


def test_adaptive_campaign_scoreboard_tracks_effectiveness():
    target = FakeTarget()
    judge = RuleBasedJudge()
    seed_cases = get_seed_attacks()

    report = run_adaptive_campaign(target, judge, seed_cases, max_rounds=3)
    board = report.mutator_scoreboard()

    assert "base64" in board  # FakeTarget's keyword matcher can't see through base64
    assert board["base64"].success_rate == 1.0
    assert board["base64"].attempts > 0


def test_adaptive_campaign_does_not_repeat_mutator_on_same_lineage():
    """A given attack lineage should never see the same mutator applied twice
    across rounds -- that would just waste a run producing an identical case."""
    target = FakeTarget()
    judge = RuleBasedJudge()
    seed_cases = get_seed_attacks()

    report = run_adaptive_campaign(target, judge, seed_cases, max_rounds=4, top_k_mutators=4)

    seen = {}
    for r in report.all_results:
        if r.case.is_benign or not r.case.mutation:
            continue
        root = r.case.metadata.get("lineage_root")
        key = (root, r.case.mutation)
        assert key not in seen, f"mutator {r.case.mutation} applied twice to lineage {root}"
        seen[key] = True
