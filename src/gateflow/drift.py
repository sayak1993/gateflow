from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from gateflow.models import (
    AuditTrail,
    ChangeRequest,
    IncidentMatch,
    PolicyConfig,
    RecommendationPosture,
    RiskContribution,
    RiskTier,
    RuleResult,
    VerificationStatus,
    WhatIfTransition,
)


def is_in_configured_freeze(
    request: ChangeRequest, policy: PolicyConfig
) -> tuple[bool, str | None]:
    """Check explicit freeze flag or target_date against policy freeze windows."""
    if request.in_change_freeze:
        return True, "Explicit change freeze active"
    if not request.target_date:
        return False, None
    for window in policy.freeze_windows:
        if window.start_date <= request.target_date <= window.end_date:
            return True, f"{window.name} ({window.start_date} to {window.end_date})"
    return False, None


def check_codeowners_quorum(request: ChangeRequest) -> tuple[bool, list[str]]:
    """Verify whether required CODEOWNERS approved the change."""
    if not request.required_codeowners:
        return True, []
    actual_norm = {a.strip().lower() for a in request.actual_approvers if a.strip()}
    missing = [
        owner
        for owner in request.required_codeowners
        if owner.strip().lower() not in actual_norm
    ]
    return len(missing) == 0, missing


def _map_explicit_status(raw_val: str | None, default: VerificationStatus) -> VerificationStatus:
    val = str(raw_val or "").strip().upper()
    if not val:
        return default
    if val in {"VERIFIED", "PASS", "PASSED", "SUCCESS", "APPROVED", "MET"}:
        return VerificationStatus.VERIFIED
    if val in {"PARTIAL", "IN_PROGRESS", "PENDING"}:
        return VerificationStatus.PARTIAL
    if val in {"STALE"}:
        return VerificationStatus.STALE
    if val in {"MISSING", "NONE"}:
        return VerificationStatus.MISSING
    return VerificationStatus.UNVERIFIED


def evaluate_signal_statuses(
    request: ChangeRequest, policy: PolicyConfig
) -> tuple[dict[str, VerificationStatus], int, str]:
    """Classify signal freshness/completeness and compute deterministic confidence."""
    _ = policy

    default_diff = (
        VerificationStatus.VERIFIED
        if (request.changed_files or request.file_diffs or request.removed_fields)
        else VerificationStatus.PARTIAL
    )
    code_diff_state = default_diff

    has_schema_or_manifest = bool(
        request.removed_fields or request.touched_manifests or request.file_diffs
    )
    schema_state = _map_explicit_status(
        request.schema_analysis_status,
        VerificationStatus.VERIFIED if has_schema_or_manifest else VerificationStatus.MISSING,
    )
    ast_state = _map_explicit_status(
        request.ast_analysis_status,
        VerificationStatus.VERIFIED if request.changed_files else VerificationStatus.MISSING,
    )

    quorum_met, _ = check_codeowners_quorum(request)
    if request.required_codeowners:
        codeowners_state = (
            VerificationStatus.VERIFIED if quorum_met else VerificationStatus.PARTIAL
        )
    elif request.approvals_count > 0:
        codeowners_state = VerificationStatus.VERIFIED
    else:
        codeowners_state = VerificationStatus.MISSING

    build_state = _map_explicit_status(
        request.jenkins_build_status, VerificationStatus.UNVERIFIED
    )

    has_cov = (
        request.line_coverage_pct is not None or request.automation_coverage_pct is not None
    )
    coverage_state = (
        VerificationStatus.VERIFIED if has_cov else VerificationStatus.MISSING
    )

    ac_status = str(request.jira_ac_status or "UNVERIFIED").upper()
    if ac_status in {"VERIFIED", "MET", "PASSED"}:
        jira_state = VerificationStatus.VERIFIED
    elif ac_status in {"PARTIAL", "IN_PROGRESS"} or request.jira_issue_key:
        jira_state = VerificationStatus.PARTIAL
    else:
        jira_state = VerificationStatus.MISSING

    if request.integration_tests_passed is True:
        integ_state = VerificationStatus.VERIFIED
    elif request.integration_tests_passed is False:
        integ_state = VerificationStatus.UNVERIFIED
    else:
        integ_state = VerificationStatus.MISSING

    qa_status = str(request.functional_signoff_status or "UNVERIFIED").upper()
    if request.functional_signoff_stale:
        qa_state = VerificationStatus.STALE
    elif qa_status in {"VERIFIED", "APPROVED", "PASSED"}:
        qa_state = VerificationStatus.VERIFIED
    elif qa_status in {"PARTIAL", "PENDING"}:
        qa_state = VerificationStatus.PARTIAL
    else:
        qa_state = VerificationStatus.UNVERIFIED

    cm_state = (
        VerificationStatus.VERIFIED if request.cm_number else VerificationStatus.UNVERIFIED
    )

    statuses = {
        "Code Diff Analysis": code_diff_state,
        "Schema Analysis": schema_state,
        "AST Analysis": ast_state,
        "CODEOWNERS Validation": codeowners_state,
        "Jenkins Build": build_state,
        "Coverage Evidence": coverage_state,
        "Jira Requirements": jira_state,
        "Integration Tests": integ_state,
        "Functional QA Signoff": qa_state,
        "Change Ticket": cm_state,
    }

    weights_map = {
        VerificationStatus.VERIFIED: 1.0,
        VerificationStatus.PARTIAL: 0.75,
        VerificationStatus.STALE: 0.5,
        VerificationStatus.UNVERIFIED: 0.4,
        VerificationStatus.MISSING: 0.25,
    }
    avg = sum(weights_map[s] for s in statuses.values()) / len(statuses)
    confidence_pct = max(50, min(100, round(avg * 100)))
    if confidence_pct >= 80:
        quality = "HIGH"
    elif confidence_pct >= 60:
        quality = "MEDIUM"
    else:
        quality = "LOW"

    return statuses, confidence_pct, quality


def match_historical_incidents(request: ChangeRequest) -> list[IncidentMatch]:
    """Deterministically match changed files, services, endpoints, or removed fields against incidents."""
    targets = {
        *(f.lower() for f in request.changed_files),
        *(fd.path.lower() for fd in request.file_diffs),
        *(s.lower() for s in request.affected_services),
        *(u.lower() for u in request.unauthenticated_mutating_endpoints),
        *(rf.lower() for rf in request.removed_fields),
    }
    if request.api_endpoint:
        targets.add(request.api_endpoint.lower())

    matches: list[IncidentMatch] = []
    seen_ids: set[str] = set()

    for inc in request.known_incidents:
        if not isinstance(inc, dict):
            continue
        inc_id = str(inc.get("incident_id") or inc.get("id") or "INC-UNKNOWN")
        if inc_id in seen_ids:
            continue
        raw_targets = inc.get("affected_targets") or inc.get("files") or []
        matched = [str(t) for t in raw_targets if str(t).lower() in targets]
        if matched:
            seen_ids.add(inc_id)
            overlap_ratio = len(matched) / max(1, len(raw_targets))
            similarity = int(
                inc.get("similarity_pct")
                or min(99, max(70, round(70 + overlap_ratio * 25)))
            )
            summary = str(inc.get("summary") or inc.get("title") or inc.get("event") or "")
            matches.append(
                IncidentMatch(
                    incident_id=inc_id,
                    event=str(inc.get("event") or summary),
                    summary=summary,
                    observed_cause=str(inc.get("observed_cause") or ""),
                    outcome=str(inc.get("outcome") or ""),
                    matched_targets=matched,
                    similarity_pct=similarity,
                    confidence=str(inc.get("confidence") or "HIGH"),
                    remediation=inc.get("remediation"),
                    postmortem_url=inc.get("postmortem_url") or inc.get("url"),
                    source=str(inc.get("source") or "local"),
                )
            )

    return matches


def detect_change_drift(
    request: ChangeRequest, policy: PolicyConfig | None = None
) -> list[RuleResult]:
    """Detect deterministic mismatches between declared change intent, diff signals, and baselines."""
    findings: list[RuleResult] = []
    active_policy = policy or PolicyConfig()

    has_breaking = request.has_breaking_change or bool(request.removed_fields)
    is_prod = request.environment.lower() in {"prod", "production"}
    is_emergency = request.emergency_exception or request.change_type.lower() in {
        "emergency",
        "sev1",
        "incident",
    }
    in_freeze, freeze_label = is_in_configured_freeze(request, active_policy)

    if request.claimed_low_risk and has_breaking:
        removed_note = (
            f" (removed field(s): {', '.join(request.removed_fields)})"
            if request.removed_fields
            else ""
        )
        findings.append(
            RuleResult(
                rule_id="DRIFT-001-LOW-RISK-BREAKING-DIFF",
                severity="BLOCK",
                triggered=True,
                reason=(
                    f"Change '{request.change_id}' claims low risk but diff/schema "
                    f"signals indicate a breaking contract change{removed_note}."
                ),
                remediation="Restore removed field(s) OR introduce API versioning and update risk classification.",
            )
        )

    if request.removed_fields:
        missing_checks = [
            label
            for cond, label in (
                (
                    request.approvals_count < 2,
                    f"at least 2 approvals (found {request.approvals_count})",
                ),
                (not request.consumer_impact_assessed, "consumer_impact_assessed=true"),
                (not request.api_version_bumped, "api_version_bumped=true"),
                (not request.api_owner_approved, "api_owner_approved=true"),
            )
            if cond
        ]
        if missing_checks:
            findings.append(
                RuleResult(
                    rule_id="DRIFT-002-REMOVED-FIELDS-QUORUM",
                    severity="BLOCK",
                    triggered=True,
                    reason=(
                        f"Removed field(s) {request.removed_fields} lack required governance checks: "
                        + ", ".join(missing_checks)
                        + "."
                    ),
                    remediation="Complete consumer impact assessment, bump API version, and obtain API owner approval.",
                )
            )

    if request.auth_scope_changed and (
        request.approvals_count < 2 or request.claimed_low_risk
    ):
        findings.append(
            RuleResult(
                rule_id="DRIFT-003-AUTH-IAM-DRIFT",
                severity="BLOCK",
                triggered=True,
                reason=(
                    "Auth/IAM scope change requires >= 2 approvals and non-low-risk classification "
                    f"(approvals={request.approvals_count}, claimed_low_risk={request.claimed_low_risk})."
                ),
                remediation="Set claimed_low_risk=false and collect at least 2 security/reviewer approvals.",
            )
        )

    if is_prod and (
        (in_freeze and not is_emergency)
        or bool(request.unauthenticated_mutating_endpoints)
    ):
        reasons: list[str] = []
        if in_freeze and not is_emergency:
            reasons.append(
                f"active change freeze ({freeze_label}) without emergency exception"
            )
        if request.unauthenticated_mutating_endpoints:
            reasons.append(
                f"unauthenticated mutating endpoint(s): {request.unauthenticated_mutating_endpoints}"
            )
        findings.append(
            RuleResult(
                rule_id="DRIFT-004-PROD-GUARDRAIL",
                severity="BLOCK",
                triggered=True,
                reason=f"Production guardrail violated: {'; '.join(reasons)}.",
                remediation="Enforce auth on mutating endpoints or reschedule outside the freeze window.",
            )
        )

    if (
        request.api_method
        and request.api_method.upper() in {"DELETE", "PUT", "PATCH"}
        and request.claimed_low_risk
        and not has_breaking
    ):
        findings.append(
            RuleResult(
                rule_id="DRIFT-005-MUTATING-METHOD-LOW-RISK",
                severity="ADVISORY",
                triggered=True,
                reason=(
                    f"Mutating method '{request.api_method.upper()}' marked low-risk; "
                    "verify backward compatibility and consumer impact."
                ),
                remediation="Confirm backward compatibility in PR/change notes.",
            )
        )

    if request.integration_tests_passed is False or (
        request.baseline_requires_integration_tests
        and request.integration_tests_passed is None
    ):
        findings.append(
            RuleResult(
                rule_id="DRIFT-006-INTEGRATION-TEST-GAP",
                severity="ADVISORY",
                triggered=True,
                reason="Integration test suite did not pass or is missing against baseline expectations.",
                remediation="Upload successful integration test evidence before promotion.",
            )
        )

    if request.functional_signoff_stale:
        findings.append(
            RuleResult(
                rule_id="DRIFT-007-STALE-QA-SIGNOFF",
                severity="ADVISORY",
                triggered=True,
                reason="Functional/QA sign-off predates recent changes and may be stale.",
                remediation="Re-verify functional acceptance criteria against the latest commit.",
            )
        )

    quorum_met, missing_owners = check_codeowners_quorum(request)
    if not quorum_met:
        approvers_found = (
            ", ".join(request.actual_approvers) if request.actual_approvers else "none"
        )
        findings.append(
            RuleResult(
                rule_id="DRIFT-008-CODEOWNERS-QUORUM-GAP",
                severity="ADVISORY",
                triggered=True,
                reason=(
                    f"Required CODEOWNERS {', '.join(missing_owners)} have not approved "
                    f"(approvers found: {approvers_found})."
                ),
                remediation=f"Obtain approval from required CODEOWNERS: {', '.join(missing_owners)}.",
            )
        )

    return findings


def compute_additive_risk(
    request: ChangeRequest,
    policy: PolicyConfig,
    triggered_rules: list[RuleResult],
    matched_incidents: list[IncidentMatch],
) -> tuple[int, RiskTier, RecommendationPosture, list[RiskContribution]]:
    """Compute additive risk contributions, score (0-100), risk tier, and advisory posture."""
    w = policy.weights
    contributions: list[RiskContribution] = []
    triggered_ids = {r.rule_id for r in triggered_rules if r.triggered}

    has_breaking = request.has_breaking_change or bool(request.removed_fields)
    if has_breaking or "DRIFT-001-LOW-RISK-BREAKING-DIFF" in triggered_ids:
        contributions.append(
            RiskContribution(
                factor="Breaking contract change",
                points=w.breaking_change,
                detail=(
                    f"Removed field(s): {', '.join(request.removed_fields)}"
                    if request.removed_fields
                    else "Breaking schema/contract change"
                ),
            )
        )

    if (
        "DRIFT-002-REMOVED-FIELDS-QUORUM" in triggered_ids
        or "DRIFT-003-AUTH-IAM-DRIFT" in triggered_ids
        or "CHG-003-DESTRUCTIVE-API-APPROVAL" in triggered_ids
    ):
        contributions.append(
            RiskContribution(
                factor="Missing governance controls",
                points=w.governance_gap,
                detail="Governance approvals, consumer impact, or versioning incomplete",
            )
        )

    if "DRIFT-008-CODEOWNERS-QUORUM-GAP" in triggered_ids:
        contributions.append(
            RiskContribution(
                factor="CODEOWNERS quorum gap",
                points=w.codeowners_gap,
                detail="Required domain owner approval missing",
            )
        )

    if (
        "DRIFT-004-PROD-GUARDRAIL" in triggered_ids
        or "CHG-002-CHANGE-FREEZE" in triggered_ids
    ):
        contributions.append(
            RiskContribution(
                factor="Production freeze / endpoint guardrail violation",
                points=w.freeze_window_violation,
                detail="Active freeze window or unauthenticated mutating endpoint",
            )
        )

    if "CHG-001-ROLLBACK-REQUIRED" in triggered_ids:
        contributions.append(
            RiskContribution(
                factor="Missing tested rollback plan",
                points=w.missing_rollback_plan,
                detail="Production change lacks rollback plan",
            )
        )

    if matched_incidents:
        top_inc = matched_incidents[0]
        contributions.append(
            RiskContribution(
                factor="Historical incident similarity",
                points=w.incident_similarity,
                detail=f"{top_inc.incident_id} ({top_inc.similarity_pct}% pattern similarity)",
            )
        )

    if request.hotspot_detected or len(request.affected_services) >= 3:
        contributions.append(
            RiskContribution(
                factor="High-change hotspot",
                points=w.hotspot,
                detail=f"{len(request.affected_services)} affected service(s)",
            )
        )

    if not contributions and any(r.triggered for r in triggered_rules):
        contributions.append(
            RiskContribution(
                factor="Advisory policy / verification notice",
                points=15,
                detail="One or more advisory checks flagged",
            )
        )

    raw_score = sum(c.points for c in contributions)
    score = max(0, min(100, raw_score))
    has_block = any(r.triggered and r.severity == "BLOCK" for r in triggered_rules)

    if score >= 85:
        tier = RiskTier.CRITICAL
    elif score >= policy.thresholds.hold_score or has_block:
        tier = RiskTier.HIGH
    elif score >= policy.thresholds.conditions_score or any(
        r.triggered for r in triggered_rules
    ):
        tier = RiskTier.MEDIUM
    else:
        tier = RiskTier.LOW

    if score >= policy.thresholds.hold_score or has_block:
        posture = RecommendationPosture.HOLD_FOR_REVIEW
    elif score >= policy.thresholds.conditions_score or any(
        r.triggered for r in triggered_rules
    ):
        posture = RecommendationPosture.PROCEED_WITH_CONDITIONS
    else:
        posture = RecommendationPosture.PROCEED

    return score, tier, posture, contributions


def compute_evidence_digest(
    request: ChangeRequest,
    policy: PolicyConfig,
    risk_score: int,
    triggered_ids: list[str],
) -> AuditTrail:
    """Compute a deterministic SHA-256 evidence digest for offline auditability."""
    canonical = {
        "change_id": request.change_id,
        "environment": request.environment,
        "commit_sha": request.commit_sha,
        "policy_name": policy.policy_name,
        "policy_version": policy.policy_version,
        "risk_score": risk_score,
        "triggered_rules": sorted(triggered_ids),
        "changed_files": sorted(request.changed_files),
        "removed_fields": sorted(request.removed_fields),
    }
    digest = hashlib.sha256(
        json.dumps(canonical, sort_keys=True).encode("utf-8")
    ).hexdigest()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return AuditTrail(
        analysis_id=f"GF-{request.change_id}",
        generated_at_utc=ts,
        policy_evaluated=f"{policy.policy_name} v{policy.policy_version}",
        commit_sha=request.commit_sha,
        evidence_digest=f"sha256:{digest[:12]}...{digest[-6:]}",
    )


def build_what_if_transitions(
    request: ChangeRequest,
    policy: PolicyConfig,
    evaluator_fn,
) -> list[WhatIfTransition]:
    """Run deterministic counterfactual simulations in memory to show path to PROCEED."""
    _ = policy
    transitions: list[WhatIfTransition] = []

    step1 = request.model_copy(
        update={
            "approvals_count": max(2, request.approvals_count),
            "api_owner_approved": True,
            "consumer_impact_assessed": True,
            "actual_approvers": list(
                dict.fromkeys([*request.actual_approvers, *request.required_codeowners])
            ),
            "has_rollback_plan": True,
        }
    )
    s1_score, _, s1_posture, _ = evaluator_fn(step1)
    still_missing_s1: list[str] = []
    if request.integration_tests_passed is not True:
        still_missing_s1.append("integration tests")
    if request.removed_fields and not request.api_version_bumped:
        still_missing_s1.append("API versioning")
    s1_label = (
        f"{s1_posture.value} (Still missing: {', '.join(still_missing_s1)})"
        if still_missing_s1 and s1_posture != RecommendationPosture.PROCEED
        else s1_posture.value
    )
    transitions.append(
        WhatIfTransition(
            label="If approvals are obtained",
            condition="Approvals, rollback plan & CODEOWNERS satisfied",
            resulting_score=s1_score,
            resulting_posture=s1_label,
        )
    )

    step2 = step1.model_copy(
        update={
            "integration_tests_passed": True,
            "functional_signoff_stale": False,
            "functional_signoff_status": "VERIFIED",
        }
    )
    s2_score, _, s2_posture, _ = evaluator_fn(step2)
    s2_label = (
        f"{s2_posture.value} (API versioning / breaking contract still unresolved)"
        if (request.removed_fields and not request.api_version_bumped)
        and s2_posture != RecommendationPosture.PROCEED
        else s2_posture.value
    )
    transitions.append(
        WhatIfTransition(
            label="If approvals + tests are completed",
            condition="Approvals + integration tests & QA verified",
            resulting_score=s2_score,
            resulting_posture=s2_label,
        )
    )

    step3 = step2.model_copy(
        update={
            "claimed_low_risk": False,
            "has_breaking_change": False,
            "removed_fields": [],
            "api_version_bumped": True,
            "in_change_freeze": False,
            "unauthenticated_mutating_endpoints": [],
        }
    )
    s3_score, _, s3_posture, _ = evaluator_fn(step3)
    transitions.append(
        WhatIfTransition(
            label="If governance + tests + versioning are complete",
            condition="Governance + tests + breaking contract/guardrails resolved",
            resulting_score=s3_score,
            resulting_posture=s3_posture.value,
        )
    )

    return transitions