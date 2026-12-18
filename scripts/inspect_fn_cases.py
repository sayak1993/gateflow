from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
BENCH_DIR = REPO_ROOT / "benchmarks"

for path_entry in (SRC_DIR, BENCH_DIR):
    if str(path_entry) not in sys.path:
        sys.path.insert(0, str(path_entry))

from run_benchmark import (  # noqa: E402
    _get_engine,
    _to_change_request,
    normalize_verdict,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect expected-BLOCKED benchmark scenarios that did not yield BLOCKED."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=BENCH_DIR / "dataset_100.json",
        help="Path to benchmark dataset JSON",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=5,
        help="Trials per scenario used in benchmark metrics",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=25,
        help="Maximum number of missed scenarios to print",
    )
    parser.add_argument(
        "--details",
        action="store_true",
        help="Print key change payload fields and triggered rule IDs for each missed scenario",
    )
    args = parser.parse_args()

    if not args.dataset.exists():
        raise FileNotFoundError(f"Dataset not found: {args.dataset}")

    scenarios: list[dict[str, Any]] = json.loads(
        args.dataset.read_text(encoding="utf-8-sig")
    )
    engine = _get_engine()
    if engine is None:
        raise RuntimeError("PolicyEngine could not be initialized.")

    missed: list[dict[str, Any]] = []
    for sc in scenarios:
        if sc.get("expected_verdict") != "BLOCKED":
            continue
        req = _to_change_request(sc["change"])
        outcome = engine.evaluate(req)
        pred = normalize_verdict(outcome.status)
        if pred != "BLOCKED":
            triggered_rules = [
                getattr(r, "rule_id", str(r))
                for r in getattr(outcome, "triggered_rules", [])
            ]
            missed.append(
                {
                    "id": sc.get("id"),
                    "group": sc.get("group"),
                    "predicted": pred,
                    "risk_score": getattr(outcome, "risk_score", None),
                    "triggered_rules": triggered_rules,
                    "change": sc.get("change", {}),
                }
            )

    print(
        f"Blocked scenarios with non-BLOCKED verdict: {len(missed)} "
        f"(x{args.trials} trials = {len(missed) * args.trials} trial FNs)"
    )
    for item in missed[: args.limit]:
        print(
            f"  {item['id']} [{item['group']}] -> predicted {item['predicted']} "
            f"(risk={item['risk_score']}, rules={item['triggered_rules']})"
        )
        if args.details:
            ch = item["change"]
            summary_fields = {
                "target_env": ch.get("target_env"),
                "claimed_low_risk": ch.get("claimed_low_risk"),
                "approvals_count": ch.get("approvals_count"),
                "has_rollback_plan": ch.get("has_rollback_plan"),
                "has_breaking_change": ch.get("has_breaking_change"),
                "removed_fields": ch.get("removed_fields"),
                "auth_scope_changed": ch.get("auth_scope_changed"),
                "unauthenticated_mutating_endpoints": ch.get(
                    "unauthenticated_mutating_endpoints"
                ),
                "in_change_freeze": ch.get("in_change_freeze"),
            }
            print(f"    change={json.dumps(summary_fields)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())