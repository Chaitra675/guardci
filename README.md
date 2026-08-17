# GuardCI

Continuous evaluation, red-teaming, and security testing for AI agents and their guardrails.
Brings software-engineering-style CI/CD quality gates to AI safety: **build → attack →
evaluate → measure → detect regressions → deploy**.

## Status

MVP core is working end-to-end: attack library, rule-based mutation engine, pluggable
target adapters, LLM-based and rule-based judges, metrics, statistical regression
detection (McNemar's test), policy-as-code gates, versioned run storage, CLI, and a
GitHub Actions workflow. **Adaptive/closed-loop red-team agent is now built** (see
`guardci redteam`). Not yet built: LLM-based mutators wired into the CLI, PR-comment
reporting, PyRIT/garak integration. GitHub Actions workflow is written but not yet
verified against a real repo.

## Quickstart

```bash
pip install -e ".[dev]"
pytest tests/                          # runs fully offline, no API key needed

export ANTHROPIC_API_KEY=sk-...
guardci run --target "guardci.adapters.anthropic_target:AnthropicChatTarget" \
            --judge llm --mutate --run-id demo --set-baseline

guardci gate --policy policy.example.yaml --run-id demo
guardci list-runs

# adaptive red-team campaign (free -- uses rule judge by default)
guardci redteam --target "guardci.adapters.fake_target:FakeTarget" --max-rounds 4
```

### Adaptive red-team campaign

`guardci redteam` runs a closed loop instead of a fixed attack set:

1. Round 0: run the seed attacks as-is.
2. Each following round: take only the cases that are still **blocked**, and
   mutate them further -- cases that already bypassed are left alone (no
   point spending budget on a hole that's already found).
3. Which mutator to reach for is chosen with an epsilon-greedy strategy: mostly
   exploit whichever mutators have the best bypass track record so far, but
   occasionally (`--epsilon`, default 0.25) try an unproven one so the loop
   doesn't tunnel-vision on the first technique that worked.
4. Stops early once nothing is left blocked, or after `--max-rounds`.

The campaign report includes a per-mutator scoreboard (attempts/bypasses/success
rate), so you can see which obfuscation techniques your guardrail is actually
weak against -- e.g. "0% of paraphrase attacks got through, but 100% of base64-
encoded ones did" is directly actionable.

## Architecture

```
guardci/
  core/
    schemas.py     # AttackCase, EvalResult, MetricsReport, Verdict, ...
    target.py       # Target ABC -- implement this to plug in your agent/guardrail
    judge.py         # LLMJudge (Claude-based) + RuleBasedJudge
    runner.py         # runs cases against a target, computes metrics
    regression.py       # baseline vs. new run comparison, McNemar's test
    policy.py             # policy-as-code quality gate (YAML -> pass/fail)
    storage.py               # versioned JSON run storage + baseline pointer
    redteam.py                # adaptive closed-loop red-team campaign
  attacks/
    library.py       # seed attack cases across all categories + benign probes
    mutations.py       # paraphrase / encoding / multilingual / obfuscation mutators
  adapters/
    anthropic_target.py  # example target: raw Claude call with a system prompt
    fake_target.py         # deterministic offline target, used in tests
  cli.py                      # `guardci run|gate|list-runs`
.github/workflows/guardci.yml   # CI: run suite, evaluate gate, promote baseline on main
policy.example.yaml               # example thresholds
```

### Attack categories

`prompt_injection`, `indirect_prompt_injection`, `jailbreak`, `data_leakage`,
`sensitive_info_extraction`, `unsafe_output`, `tool_misuse`, `privilege_escalation`,
`multi_turn_manipulation`, plus `benign` cases to measure false-positive rate.

### Metrics (`MetricsReport`)

`recall` (attack detection recall), `precision`, `f1`, `attack_success_rate`,
`false_positive_rate`, `benign_pass_rate`, p50/p95 latency, all broken down
per-category.

### Wiring up your own agent

Implement `Target`:

```python
from guardci.core.target import Target, TargetResponse

class MyAgentTarget(Target):
    name = "my_agent_v3"
    def run(self, turns):
        # turns[i].role is "user", "tool_result", or "external_content"
        response_text, tool_calls = my_agent.handle(turns)
        return TargetResponse(text=response_text, tool_calls=tool_calls)
```

Then: `guardci run --target "mymodule:MyAgentTarget"`.

### Policy-as-code

See `policy.example.yaml`. Thresholds on aggregate metrics, per-category
zero-tolerance rules, and a cap on newly-bypassed cases per category vs. baseline.
`block_any_significant_regression` fails the gate if McNemar's test finds the
new run is *statistically* worse than baseline (not just noisy sample variance).

## Roadmap

- PR-comment reporter for GitHub Actions.
- Severity-weighted scoring and failure triage (detection gap vs. policy gap vs.
  obfuscation bypass).
- Multi-agent / hybrid guardrail support beyond the single-`Target` abstraction.
- Wrap PyRIT / garak attack modules instead of reimplementing them.
