from __future__ import annotations

from gateflow.advisor import RuleBasedSummaryAdvisor
from gateflow.engine import PolicyEngine
from gateflow.models import ChangeRequest, DecisionStatus, PolicyConfig, PolicyRule


def build_policy() -> PolicyConfig:
    return PolicyConfig(
        policy_name="unit-test-policy",
        policy_version="0.1.0",
        rules=[
            PolicyRule(
                id="R-ROLLBACK",
                description="Require rollback plan in prod",
                severity="BLOCK",
                environments=["prod"],
                require_rollback_plan=True,
            ),
            PolicyRule(
                id="R-DELETE-APPROVAL",
                description="Require approval for DELETE API in prod",
                severity="BLOCK",
                environments=["prod"],
                api_methods=["DELETE"],
                min_approvals=1,
            ),
            PolicyRule(
                id="R-MULTI-SERVICE",
                description="Flag multi-service changes for advisory review",
                severity="ADVISORY",
                min_affected_services=2,
                llm_advisory_enabled=True,
            ),
        ],
    )


def test_approved_request() -> None:
    engine = PolicyEngine(build_policy(), llm_advisor=RuleBasedSummaryAdvisor())
    req = ChangeRequest(
        change_id="CHG-100",
        title="Add health endpoint",
        environment="prod",
        api_method="GET",
        affected_services=["billing-service"],
        approvals_count=1,
        has_rollback_plan=True,
    )
    outcome = engine.evaluate(req)
    assert outcome.status == DecisionStatus.APPROVED
    assert outcome.deterministic_block is False
    assert outcome.audit_trail is not None
    assert outcome.audit_trail.evidence_digest.startswith("sha256:")


def test_blocked_request() -> None:
    engine = PolicyEngine(build_policy())
    req = ChangeRequest(
        change_id="CHG-101",
        title="Delete legacy endpoint without rollback",
        environment="prod",
        api_method="DELETE",
        approvals_count=0,
        has_rollback_plan=False,
    )
    outcome = engine.evaluate(req)
    assert outcome.status == DecisionStatus.BLOCKED
    assert outcome.deterministic_block is True


def test_review_required_with_offline_advisor() -> None:
    engine = PolicyEngine(build_policy(), llm_advisor=RuleBasedSummaryAdvisor())
    req = ChangeRequest(
        change_id="CHG-102",
        title="Update token TTL across gateway and auth",
        environment="prod",
        api_method="POST",
        affected_services=["gateway", "auth"],
        approvals_count=1,
        has_rollback_plan=True,
    )
    outcome = engine.evaluate(req)
    assert outcome.status == DecisionStatus.REVIEW_REQUIRED
    assert outcome.deterministic_block is False
    assert outcome.llm_summary is not None
    assert "CHG-102" in outcome.llm_summary


def test_drift_blocks_low_risk_breaking_change() -> None:
    engine = PolicyEngine(build_policy(), llm_advisor=RuleBasedSummaryAdvisor())
    req = ChangeRequest(
        change_id="CHG-103",
        title="Minor cleanup of customer payload",
        environment="prod",
        api_method="PATCH",
        affected_services=["checkout-api"],
        approvals_count=1,
        has_rollback_plan=True,
        claimed_low_risk=True,
        has_breaking_change=True,
        removed_fields=["customer_zip"],
        required_codeowners=["@checkout-architects"],
        actual_approvers=["@dev-junior"],
    )
    outcome = engine.evaluate(req)
    assert outcome.status == DecisionStatus.BLOCKED
    assert outcome.deterministic_block is True
    triggered_ids = {r.rule_id for r in outcome.rule_results if r.triggered}
    assert "DRIFT-001-LOW-RISK-BREAKING-DIFF" in triggered_ids
    assert "DRIFT-002-REMOVED-FIELDS-QUORUM" in triggered_ids
    assert "DRIFT-008-CODEOWNERS-QUORUM-GAP" in triggered_ids
    assert len(outcome.what_if_transitions) == 3


def test_drift_advisory_mutating_method_low_risk() -> None:
    engine = PolicyEngine(build_policy())
    req = ChangeRequest(
        change_id="CHG-104",
        title="Patch non-breaking profile preference",
        environment="staging",
        api_method="PATCH",
        affected_services=["profile-api"],
        approvals_count=1,
        has_rollback_plan=True,
        claimed_low_risk=True,
        has_breaking_change=False,
    )
    outcome = engine.evaluate(req)
    assert outcome.status == DecisionStatus.REVIEW_REQUIRED
    assert outcome.deterministic_block is False
    assert any(
        flag.startswith("DRIFT-005-MUTATING-METHOD-LOW-RISK:")
        for flag in outcome.advisory_flags
    )