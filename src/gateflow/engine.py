from __future__ import annotations

from pathlib import Path
from typing import Protocol

import yaml

from gateflow.drift import detect_change_drift
from gateflow.models import (
    ChangeRequest,
    DecisionOutcome,
    DecisionStatus,
    PolicyConfig,
    PolicyRule,
    RuleResult,
)


class LLMAdvisor(Protocol):
    def evaluate_change(
        self, request: ChangeRequest, triggered_rules: list[RuleResult]
    ) -> str:
        """Return a concise risk summary or escalation note for advisory cases."""
        ...


class PolicyEngine:
    def __init__(
        self,
        policy: PolicyConfig,
        llm_advisor: LLMAdvisor | None = None,
        enable_drift_checks: bool = True,
    ) -> None:
        self.policy = policy
        self.llm_advisor = llm_advisor
        self.enable_drift_checks = enable_drift_checks

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        llm_advisor: LLMAdvisor | None = None,
        enable_drift_checks: bool = True,
    ) -> PolicyEngine:
        raw_data = yaml.safe_load(Path(path).read_text(encoding="utf-8-sig"))
        config = PolicyConfig.model_validate(raw_data or {})
        return cls(
            policy=config,
            llm_advisor=llm_advisor,
            enable_drift_checks=enable_drift_checks,
        )

    def _matches_environment(self, rule: PolicyRule, request: ChangeRequest) -> bool:
        if not rule.environments:
            return True
        return request.environment.lower() in {
            env.lower() for env in rule.environments
        }

    def _evaluate_rule(self, rule: PolicyRule, request: ChangeRequest) -> RuleResult:
        if not self._matches_environment(rule, request):
            return RuleResult(
                rule_id=rule.id,
                severity=rule.severity,
                triggered=False,
                reason=f"Environment '{request.environment}' out of rule scope.",
            )

        if rule.require_rollback_plan and not request.has_rollback_plan:
            return RuleResult(
                rule_id=rule.id,
                severity=rule.severity,
                triggered=True,
                reason="Missing rollback plan for target environment.",
            )

        if rule.freeze_active and request.change_type.lower() in {
            ct.lower() for ct in rule.blocked_change_types
        }:
            return RuleResult(
                rule_id=rule.id,
                severity=rule.severity,
                triggered=True,
                reason=f"Change type '{request.change_type}' blocked during active freeze window.",
            )

        if rule.api_methods and request.api_method:
            matched_methods = {m.upper() for m in rule.api_methods}
            if (
                request.api_method.upper() in matched_methods
                and request.approvals_count < rule.min_approvals
            ):
                return RuleResult(
                    rule_id=rule.id,
                    severity=rule.severity,
                    triggered=True,
                    reason=(
                        f"API method '{request.api_method.upper()}' requires at least "
                        f"{rule.min_approvals} approval(s); found {request.approvals_count}."
                    ),
                )

        if rule.min_affected_services is not None:
            if len(request.affected_services) >= rule.min_affected_services:
                return RuleResult(
                    rule_id=rule.id,
                    severity=rule.severity,
                    triggered=True,
                    reason=(
                        f"Change impacts {len(request.affected_services)} services "
                        f"(threshold: {rule.min_affected_services})."
                    ),
                )

        return RuleResult(
            rule_id=rule.id,
            severity=rule.severity,
            triggered=False,
            reason="Rule conditions satisfied.",
        )

    def evaluate(self, request: ChangeRequest) -> DecisionOutcome:
        results = [self._evaluate_rule(rule, request) for rule in self.policy.rules]
        if self.enable_drift_checks:
            results.extend(detect_change_drift(request))

        triggered_blocks = [
            r for r in results if r.triggered and r.severity == "BLOCK"
        ]
        triggered_advisories = [
            r for r in results if r.triggered and r.severity == "ADVISORY"
        ]

        deterministic_block = len(triggered_blocks) > 0
        advisory_flags = [
            f"{r.rule_id}: {r.reason}" for r in triggered_advisories
        ]

        llm_summary: str | None = None
        if triggered_advisories and self.llm_advisor is not None:
            llm_summary = self.llm_advisor.evaluate_change(request, triggered_advisories)

        if deterministic_block:
            status = DecisionStatus.BLOCKED
        elif advisory_flags:
            status = DecisionStatus.REVIEW_REQUIRED
        else:
            status = DecisionStatus.APPROVED

        return DecisionOutcome(
            change_id=request.change_id,
            policy_name=self.policy.policy_name,
            policy_version=self.policy.policy_version,
            status=status,
            deterministic_block=deterministic_block,
            advisory_flags=advisory_flags,
            llm_summary=llm_summary,
            rule_results=results,
        )
