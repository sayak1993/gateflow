from __future__ import annotations

from pathlib import Path
from typing import Protocol

import yaml

from gateflow.advisor import RuleBasedSummaryAdvisor
from gateflow.drift import (
    build_what_if_transitions,
    compute_additive_risk,
    compute_evidence_digest,
    detect_change_drift,
    evaluate_signal_statuses,
    is_in_configured_freeze,
    match_historical_incidents,
)
from gateflow.models import (
    ChangeRequest,
    DecisionOutcome,
    DecisionStatus,
    FileDiffSummary,
    PolicyConfig,
    PolicyRule,
    ReferenceLink,
    RiskTier,
    RuleResult,
)


class SummaryAdvisor(Protocol):
    def evaluate_change(
        self, request: ChangeRequest, triggered_rules: list[RuleResult]
    ) -> str:
        """Return a concise risk summary or escalation note for advisory cases."""
        ...


class PolicyEngine:
    def __init__(
        self,
        policy: PolicyConfig,
        llm_advisor: SummaryAdvisor | None = None,
        enable_drift_checks: bool = True,
        enforce: bool = False,
    ) -> None:
        self.policy = policy
        self.llm_advisor = llm_advisor
        self.enable_drift_checks = enable_drift_checks
        self.enforce = enforce

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        llm_advisor: SummaryAdvisor | None = None,
        enable_drift_checks: bool = True,
        enforce: bool = False,
    ) -> PolicyEngine:
        raw_data = yaml.safe_load(Path(path).read_text(encoding="utf-8-sig"))
        config = PolicyConfig.model_validate(raw_data or {})
        return cls(
            policy=config,
            llm_advisor=llm_advisor,
            enable_drift_checks=enable_drift_checks,
            enforce=enforce,
        )

    def _matches_environment(self, rule: PolicyRule, request: ChangeRequest) -> bool:
        if not rule.environments:
            return True
        return request.environment.lower() in {env.lower() for env in rule.environments}

    def _is_emergency(self, request: ChangeRequest) -> bool:
        return bool(
            request.emergency_exception
            or request.change_type.lower() in {"emergency", "sev1", "incident"}
        )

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
                remediation="Document and attach a tested rollback plan before deployment.",
            )

        blocked_types = {ct.lower() for ct in rule.blocked_change_types}
        in_freeze, freeze_label = is_in_configured_freeze(request, self.policy)
        if (
            rule.freeze_active
            and in_freeze
            and not (rule.allow_emergency_bypass and self._is_emergency(request))
            and request.change_type.lower() in blocked_types
        ):
            return RuleResult(
                rule_id=rule.id,
                severity=rule.severity,
                triggered=True,
                reason=(
                    f"Change type '{request.change_type}' blocked during active change freeze"
                    + (f" ({freeze_label})." if freeze_label else ".")
                ),
                remediation="Reschedule outside freeze window or obtain approved emergency exception.",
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
                    remediation=f"Collect at least {rule.min_approvals} approval(s) for this mutating API change.",
                )

        if (
            rule.min_affected_services is not None
            and len(request.affected_services) >= rule.min_affected_services
        ):
            return RuleResult(
                rule_id=rule.id,
                severity=rule.severity,
                triggered=True,
                reason=(
                    f"Change impacts {len(request.affected_services)} services "
                    f"(threshold: {rule.min_affected_services})."
                ),
                remediation="Verify downstream service dependencies and release readiness checklist.",
            )

        return RuleResult(
            rule_id=rule.id,
            severity=rule.severity,
            triggered=False,
            reason="Rule conditions satisfied.",
        )

    def _evaluate_core(self, request: ChangeRequest):
        policy_results = [self._evaluate_rule(rule, request) for rule in self.policy.rules]
        drift_results = (
            detect_change_drift(request, self.policy) if self.enable_drift_checks else []
        )
        results = policy_results + drift_results
        matched_incidents = match_historical_incidents(request)
        score, tier, posture, contributions = compute_additive_risk(
            request=request,
            policy=self.policy,
            triggered_rules=results,
            matched_incidents=matched_incidents,
        )
        return results, drift_results, matched_incidents, score, tier, posture, contributions

    def _dedupe_consumers(self, consumers: list[str]) -> list[str]:
        unique: list[str] = []
        for item in consumers:
            name = str(item).strip()
            if name and name not in unique:
                unique.append(name)
        return unique

    def _build_file_diffs(self, request: ChangeRequest) -> list[FileDiffSummary]:
        if request.file_diffs:
            return list(request.file_diffs)
        return [
            FileDiffSummary(
                path=path,
                change_type="MODIFIED",
                category="Source / Config",
                owners=list(request.required_codeowners),
                additions=0,
                deletions=0,
                highlights=[],
            )
            for path in request.changed_files
        ]

    def _build_reference_links(
        self, request: ChangeRequest, matched_incidents
    ) -> list[ReferenceLink]:
        links: list[ReferenceLink] = list(self.policy.reference_links)
        for inc in matched_incidents:
            if inc.postmortem_url:
                links.append(
                    ReferenceLink(
                        title=f"Incident Resolution ({inc.incident_id})",
                        url=inc.postmortem_url,
                        note=f"{inc.similarity_pct}% pattern match",
                    )
                )
        for rb in request.runbook_links:
            if isinstance(rb, dict) and rb.get("url"):
                links.append(
                    ReferenceLink(
                        title=str(rb.get("title") or "Service Runbook"),
                        url=str(rb["url"]),
                        note=str(rb.get("note") or ""),
                    )
                )
        if request.jira_issue_key and request.jira_url:
            links.append(
                ReferenceLink(
                    title=f"Jira Issue ({request.jira_issue_key})",
                    url=request.jira_url,
                )
            )
        if request.cm_number and request.cm_url:
            links.append(
                ReferenceLink(
                    title=f"ITSM Change Record ({request.cm_number})",
                    url=request.cm_url,
                )
            )
        return links

    def evaluate(self, request: ChangeRequest) -> DecisionOutcome:
        (
            results,
            drift_results,
            matched_incidents,
            risk_score,
            risk_tier,
            posture,
            contributions,
        ) = self._evaluate_core(request)

        triggered = [r for r in results if r.triggered]
        triggered_blocks = [r for r in triggered if r.severity == "BLOCK"]
        triggered_advisories = [r for r in triggered if r.severity == "ADVISORY"]

        drift_flags = [f"{r.rule_id}: {r.reason}" for r in drift_results if r.triggered]
        advisory_flags = [f"{r.rule_id}: {r.reason}" for r in triggered_advisories]

        signal_statuses, confidence_pct, evidence_quality = evaluate_signal_statuses(
            request, self.policy
        )
        consumers = self._dedupe_consumers(request.downstream_consumers)
        consumers_count = (
            request.known_consumers_count
            if request.known_consumers_count is not None
            else len(consumers)
        )

        remediation_actions: list[str] = []
        for action in [
            *(r.remediation for r in triggered if r.remediation),
            *(inc.remediation for inc in matched_incidents if inc.remediation),
        ]:
            if action not in remediation_actions:
                remediation_actions.append(action)

        what_if = build_what_if_transitions(
            request=request,
            policy=self.policy,
            evaluator_fn=lambda sim_req: self._evaluate_core(sim_req)[3:],
        )

        ref_links = self._build_reference_links(request, matched_incidents)
        audit = compute_evidence_digest(
            request=request,
            policy=self.policy,
            risk_score=risk_score,
            triggered_ids=[r.rule_id for r in triggered],
        )

        deterministic_block = bool(triggered_blocks)

        if deterministic_block:
            status = DecisionStatus.BLOCKED
        elif advisory_flags:
            status = DecisionStatus.REVIEW_REQUIRED
        else:
            status = DecisionStatus.APPROVED

        impact_rating = (
            request.impact_rating.upper()
            if request.impact_rating
            else (
                RiskTier.HIGH.value
                if risk_tier in {RiskTier.CRITICAL, RiskTier.HIGH}
                else risk_tier.value
            )
        )

        consequences = list(request.possible_consequences)
        if not consequences and (request.has_breaking_change or request.removed_fields):
            consequences = [
                "Consumer API incompatibility",
                "Downstream processing or validation errors",
                "Potential rollback or elevated incident review",
            ]

        llm_summary: str | None = None
        if triggered and self.llm_advisor is not None:
            llm_summary = self.llm_advisor.evaluate_change(request, triggered)

        outcome = DecisionOutcome(
            change_id=request.change_id,
            title=request.title,
            environment=request.environment,
            application=request.application,
            policy_name=self.policy.policy_name,
            policy_version=self.policy.policy_version,
            status=status,
            recommendation_posture=posture,
            enforced=self.enforce,
            risk_score=risk_score,
            risk_tier=risk_tier,
            signal_match_confidence_pct=confidence_pct,
            evidence_quality=evidence_quality,
            deterministic_block=deterministic_block,
            drift_flags=drift_flags,
            advisory_flags=advisory_flags,
            risk_contributions=contributions,
            remediation_actions=remediation_actions,
            what_if_transitions=what_if,
            signal_statuses=signal_statuses,
            file_diffs=self._build_file_diffs(request),
            changed_files=list(request.changed_files),
            affected_services=list(request.affected_services),
            removed_fields=list(request.removed_fields),
            auth_scope_changed=request.auth_scope_changed,
            touched_manifests=list(request.touched_manifests),
            ai_configs_touched=list(request.ai_configs_touched),
            downstream_consumers=consumers,
            known_consumers_count=consumers_count,
            affected_services_count=len(request.affected_services),
            production_traffic_share_pct=request.production_traffic_share_pct,
            impact_rating=impact_rating,
            possible_consequences=consequences,
            affected_domains=list(request.affected_domains),
            matched_incidents=matched_incidents,
            reference_links=ref_links,
            llm_summary=llm_summary,
            rule_results=results,
            audit_trail=audit,
        )

        offline_synthesizer = (
            self.llm_advisor
            if isinstance(self.llm_advisor, RuleBasedSummaryAdvisor)
            else RuleBasedSummaryAdvisor()
        )
        outcome.executive_summary = offline_synthesizer.build_executive_summary(outcome)
        return outcome