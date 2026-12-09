from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from gateflow.advisor import RuleBasedSummaryAdvisor
from gateflow.engine import PolicyEngine
from gateflow.models import ChangeRequest, DecisionStatus, PolicyConfig


def load_policy(policy_path: Path) -> PolicyConfig:
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8-sig"))
    return PolicyConfig.model_validate(raw)


def load_change_request(input_path: Path) -> ChangeRequest:
    raw = json.loads(input_path.read_text(encoding="utf-8-sig"))
    return ChangeRequest.model_validate(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gateflow",
        description="Evaluate an ITSM/API change request against a governance policy.",
    )
    parser.add_argument("--policy", required=True, type=Path, help="Path to policy YAML file")
    parser.add_argument("--input", required=True, type=Path, help="Path to change request JSON file")
    parser.add_argument(
        "--no-advisory",
        action="store_true",
        help="Disable advisory summary generation on REVIEW_REQUIRED outcomes",
    )
    args = parser.parse_args(argv)

    policy = load_policy(args.policy)
    request = load_change_request(args.input)
    advisor = None if args.no_advisory else RuleBasedSummaryAdvisor()
    engine = PolicyEngine(policy, llm_advisor=advisor)
    outcome = engine.evaluate(request)

    print(outcome.model_dump_json(indent=2))
    return 1 if outcome.status == DecisionStatus.BLOCKED else 0


if __name__ == "__main__":
    sys.exit(main())
