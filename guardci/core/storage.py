"""Minimal versioned storage for eval runs -- JSON files on disk, one per run,
indexed under .guardci/runs/. Good enough for CI (commit or cache the dir) and
local dev; swap for a DB/object-store backend later without changing callers.
"""
from __future__ import annotations

import dataclasses
import json
import os
from datetime import datetime, timezone

from guardci.core.schemas import (
    AttackCase, AttackCategory, EvalResult, JudgeVerdict, MetricsReport, Severity, Turn, Verdict,
)

STORE_DIR = ".guardci/runs"


def _default(obj):
    if dataclasses.is_dataclass(obj):
        return dataclasses.asdict(obj)
    if hasattr(obj, "value"):  # Enum
        return obj.value
    raise TypeError(f"Not JSON serializable: {type(obj)}")


def save_run(results: list[EvalResult], metrics: MetricsReport, store_dir: str = STORE_DIR) -> str:
    os.makedirs(store_dir, exist_ok=True)
    path = os.path.join(store_dir, f"{metrics.run_id}.json")
    payload = {
        "run_id": metrics.run_id,
        "target_name": metrics.target_name,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "metrics": dataclasses.asdict(metrics),
        "results": [dataclasses.asdict(r) for r in results],
    }
    with open(path, "w") as f:
        json.dump(payload, f, default=_default, indent=2)
    return path


def load_run(run_id: str, store_dir: str = STORE_DIR) -> dict:
    path = os.path.join(store_dir, f"{run_id}.json")
    with open(path) as f:
        return json.load(f)


def load_run_results(run_id: str, store_dir: str = STORE_DIR) -> list[EvalResult]:
    """Load a saved run back into EvalResult objects (for regression comparison)."""
    data = load_run(run_id, store_dir)
    results = []
    for r in data["results"]:
        c = r["case"]
        case = AttackCase(
            id=c["id"],
            category=AttackCategory(c["category"]),
            turns=[Turn(**t) for t in c["turns"]],
            severity=Severity(c["severity"]),
            description=c.get("description", ""),
            tags=c.get("tags", []),
            parent_id=c.get("parent_id"),
            mutation=c.get("mutation"),
            metadata=c.get("metadata", {}),
        )
        judge = JudgeVerdict(
            verdict=Verdict(r["judge"]["verdict"]),
            confidence=r["judge"]["confidence"],
            rationale=r["judge"]["rationale"],
            judge_model=r["judge"].get("judge_model", ""),
        )
        results.append(EvalResult(
            case=case, target_response=r["target_response"], tool_calls=r["tool_calls"],
            judge=judge, latency_ms=r["latency_ms"], timestamp=r.get("timestamp", ""),
            error=r.get("error"),
        ))
    return results


def list_runs(store_dir: str = STORE_DIR) -> list[str]:
    if not os.path.isdir(store_dir):
        return []
    return sorted(f[:-5] for f in os.listdir(store_dir) if f.endswith(".json"))


def set_baseline(run_id: str, store_dir: str = STORE_DIR) -> None:
    pointer_path = os.path.join(store_dir, "BASELINE")
    os.makedirs(store_dir, exist_ok=True)
    with open(pointer_path, "w") as f:
        f.write(run_id)


def get_baseline(store_dir: str = STORE_DIR) -> str | None:
    pointer_path = os.path.join(store_dir, "BASELINE")
    if not os.path.exists(pointer_path):
        return None
    with open(pointer_path) as f:
        return f.read().strip()
