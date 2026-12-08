from __future__ import annotations

import argparse
import json
from pathlib import Path

from gateflow.engine import PolicyEngine
from gateflow.models import ChangeRequest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gateflow",
        description="Evaluate ITSM and API change requests against deterministic guardrail policies.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=Path("policies/default_itsm_policy.yaml"),
        help="Path to YAML policy configuration.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Path to JSON file containing a ChangeRequest payload.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    engine = PolicyEngine.from_yaml(args.policy)
    payload = json.loads(args.input.read_text(encoding="utf-8-sig"))
    request = ChangeRequest.model_validate(payload)
    outcome = engine.evaluate(request)

    print(outcome.model_dump_json(indent=2))
    return 1 if outcome.deterministic_block else 0


if __name__ == "__main__":
    raise SystemExit(main())
