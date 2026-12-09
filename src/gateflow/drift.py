from __future__ import annotations

from gateflow.models import ChangeRequest, RuleResult


def detect_change_drift(request: ChangeRequest) -> list[RuleResult]:
    """Detect contradictions between declared change intent and technical diff signals."""
    findings: list[RuleResult] = []

    claimed_low_risk = bool(request.metadata.get("claimed_low_risk", False))
    has_breaking_change = bool(request.metadata.get("has_breaking_change", False))
    auth_scope_changed = bool(request.metadata.get("auth_scope_changed", False))
    removed_fields = request.metadata.get("removed_fields", [])

    if claimed_low_risk and has_breaking_change:
        findings.append(
            RuleResult(
                rule_id="DRIFT-001-LOW-RISK-BREAKING-DIFF",
                severity="BLOCK",
                triggered=True,
                reason=(
                    f"Change '{request.change_id}' claims low risk but technical diff "
                    "indicates a breaking change."
                ),
            )
        )

    if isinstance(removed_fields, list) and len(removed_fields) > 0:
        missing_requirements: list[str] = []
        if request.approvals_count < 2:
            missing_requirements.append(f"min 2 approvals (found {request.approvals_count})")
        if not bool(request.metadata.get("consumer_impact_assessed", False)):
            missing_requirements.append("consumer_impact_assessed=true")
        if not bool(request.metadata.get("api_version_bumped", False)):
            missing_requirements.append("api_version_bumped=true")
        if not bool(request.metadata.get("api_owner_approved", False)):
            missing_requirements.append("api_owner_approved=true")

        if missing_requirements:
            findings.append(
                RuleResult(
                    rule_id="DRIFT-002-REMOVED-FIELDS-QUORUM",
                    severity="BLOCK",
                    triggered=True,
                    reason=(
                        f"Removed API/schema field(s) {removed_fields} require additional "
                        f"governance parameters: {', '.join(missing_requirements)}."
                    ),
                )
            )

    if auth_scope_changed and request.approvals_count < 2:
        findings.append(
            RuleResult(
                rule_id="DRIFT-003-AUTH-SCOPE-QUORUM",
                severity="BLOCK",
                triggered=True,
                reason=(
                    "Authentication or permission scope changed; requires at least "
                    f"2 approvals (found {request.approvals_count})."
                ),
            )
        )

    if (
        request.api_method
        and request.api_method.upper() in {"DELETE", "PUT", "PATCH"}
        and claimed_low_risk
        and not has_breaking_change
    ):
        findings.append(
            RuleResult(
                rule_id="DRIFT-004-MUTATING-METHOD-LOW-RISK",
                severity="ADVISORY",
                triggered=True,
                reason=(
                    f"Mutating method '{request.api_method.upper()}' submitted with "
                    "'claimed_low_risk=true'; verify consumer compatibility."
                ),
            )
        )

    return findings
