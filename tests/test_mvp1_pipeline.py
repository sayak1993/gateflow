from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
BENCH_DIR = REPO_ROOT / "benchmarks"

for path_entry in (SRC_DIR, SCRIPTS_DIR, BENCH_DIR):
    if str(path_entry) not in sys.path:
        sys.path.insert(0, str(path_entry))

from build_change_json import build_change_payload  # noqa: E402
from gateflow.cli import main as cli_main  # noqa: E402
from gateflow.engine import PolicyEngine  # noqa: E402
from gateflow.models import ChangeRequest, PolicyConfig  # noqa: E402
from run_benchmark import compute_metrics  # noqa: E402


def test_build_change_payload_extracts_breaking_diff_and_file_diffs(
    tmp_path: Path,
) -> None:
    sample_diff = """diff --git a/services/billing/schema.yaml b/services/billing/schema.yaml
--- a/services/billing/schema.yaml
+++ b/services/billing/schema.yaml
@@ -10,2 +10,1 @@
-  legacy_tax_code: string
+  tax_code_v2: string
"""
    payload = build_change_payload(
        changed_files=["services/billing/schema.yaml"],
        diff_text=sample_diff,
        external_meta={
            "change_id": "CHG-502",
            "environment": "prod",
            "required_codeowners": ["@billing-architects"],
        },
        repo_root=tmp_path,
    )

    req = ChangeRequest.model_validate(payload)
    assert req.change_id == "CHG-502"
    assert req.affected_services == ["billing"]
    assert "legacy_tax_code" in req.removed_fields
    assert req.has_breaking_change is True
    assert len(req.file_diffs) == 1
    assert req.file_diffs[0].path == "services/billing/schema.yaml"
    assert req.file_diffs[0].category == "Schema / Contract"
    assert req.file_diffs[0].additions == 1
    assert req.file_diffs[0].deletions == 1
    assert req.file_diffs[0].owners == ["@billing-architects"]


def test_cli_non_blocking_vs_enforce_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_path = REPO_ROOT / "policies" / "default_itsm_policy.yaml"
    if not policy_path.exists():
        pytest.skip("policies/default_itsm_policy.yaml not found")

    change_file = tmp_path / "change.json"
    change_file.write_text(
        json.dumps(
            {
                "change_id": "CHG-BLOCK-900",
                "title": "Breaking prod change without rollback",
                "environment": "prod",
                "api_method": "DELETE",
                "approvals_count": 0,
                "has_rollback_plan": False,
                "has_breaking_change": True,
                "removed_fields": ["account_secret"],
            }
        ),
        encoding="utf-8",
    )

    rc_non_blocking = cli_main(
        ["--policy", str(policy_path), "--input", str(change_file)]
    )
    _ = capsys.readouterr()
    assert rc_non_blocking == 0

    rc_enforced = cli_main(
        [
            "--policy",
            str(policy_path),
            "--input",
            str(change_file),
            "--enforce",
        ]
    )
    _ = capsys.readouterr()
    assert rc_enforced == 1


def test_executive_summary_respects_claimed_low_risk_false_and_no_incidents() -> None:
    engine = PolicyEngine(policy=PolicyConfig())
    req = ChangeRequest(
        change_id="CHG-502",
        title="Update billing schema tax code",
        environment="prod",
        application="billing",
        approvals_count=2,
        has_rollback_plan=True,
        required_codeowners=["@billing-architects"],
        actual_approvers=[],
        claimed_low_risk=False,
        has_breaking_change=True,
        removed_fields=["legacy_tax_code"],
        known_incidents=[],
    )

    outcome = engine.evaluate(req)
    summary = outcome.executive_summary or ""
    assert "classified as Low Risk" not in summary
    assert "declared as low risk" not in summary
    assert "incident history" not in summary.lower()
    assert "legacy_tax_code" in summary
    assert "pausing promotion" in summary


def test_benchmark_compute_metrics_shape() -> None:
    sample_scenarios = [
        {
            "id": "GF-001",
            "group": "A_COMPLIANT",
            "expected_verdict": "APPROVED",
            "pr_description": "Safe patch update",
            "invariant_tags": [],
            "change": {
                "change_id": "CHG-A-01",
                "claimed_low_risk": True,
                "declared_change_type": "patch",
                "has_rollback_plan": True,
                "approvals_count": 2,
                "has_breaking_change": False,
                "removed_fields": [],
                "auth_scope_changed": False,
                "unauthenticated_mutating_endpoints": [],
                "affected_services": ["billing-api"],
                "target_env": "prod",
                "in_change_freeze": False,
            },
        }
    ]
    metrics = compute_metrics(sample_scenarios, trials_per_scenario=2)
    assert set(metrics.keys()) == {"Metadata-Only", "Pure LLM", "gateflow Hybrid"}
    assert metrics["gateflow Hybrid"]["determinism_pct"] == 100.0