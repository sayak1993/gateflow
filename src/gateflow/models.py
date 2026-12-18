from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class DecisionStatus(str, Enum):
    APPROVED = "APPROVED"
    BLOCKED = "BLOCKED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


class RecommendationPosture(str, Enum):
    PROCEED = "PROCEED"
    PROCEED_WITH_CONDITIONS = "PROCEED WITH CONDITIONS"
    HOLD_FOR_REVIEW = "HOLD FOR REVIEW"


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    STALE = "STALE"
    UNVERIFIED = "UNVERIFIED"
    MISSING = "MISSING"


class RiskTier(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FileDiffSummary(BaseModel):
    path: str
    change_type: str = "MODIFIED"
    category: str = "Source / Config"
    owners: list[str] = Field(default_factory=list)
    additions: int = Field(default=0, ge=0)
    deletions: int = Field(default=0, ge=0)
    highlights: list[str] = Field(default_factory=list)


class IncidentMatch(BaseModel):
    incident_id: str
    event: str = ""
    summary: str = ""
    observed_cause: str = ""
    outcome: str = ""
    matched_targets: list[str] = Field(default_factory=list)
    similarity_pct: int = Field(default=85, ge=0, le=100)
    confidence: str = "HIGH"
    remediation: str | None = None
    postmortem_url: str | None = None
    source: str = "local"


class RiskContribution(BaseModel):
    factor: str
    points: int
    detail: str = ""


class WhatIfTransition(BaseModel):
    label: str
    condition: str
    resulting_score: int = Field(ge=0, le=100)
    resulting_posture: str


class ReferenceLink(BaseModel):
    title: str
    url: str
    note: str = ""


class AuditTrail(BaseModel):
    analysis_id: str
    generated_at_utc: str
    policy_evaluated: str
    commit_sha: str = "HEAD"
    evidence_digest: str
    analysis_engine: str = "GateFlow 0.1.0 (Offline Deterministic)"


class ChangeRequest(BaseModel):
    change_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    environment: str = Field(default="staging")
    application: str = Field(default="Unspecified Service")
    change_type: str = Field(default="normal")
    commit_sha: str = Field(default="HEAD")
    target_date: str | None = Field(default=None)

    api_method: str | None = Field(default=None)
    api_endpoint: str | None = Field(default=None)
    affected_services: list[str] = Field(default_factory=list)
    changed_files: list[str] = Field(default_factory=list)
    file_diffs: list[FileDiffSummary] = Field(default_factory=list)
    touched_manifests: list[str] = Field(default_factory=list)
    ai_configs_touched: list[str] = Field(default_factory=list)

    # Ownership & approvals
    approvals_count: int = Field(default=0, ge=0)
    approver_roles: list[str] = Field(default_factory=list)
    required_codeowners: list[str] = Field(default_factory=list)
    actual_approvers: list[str] = Field(default_factory=list)
    has_rollback_plan: bool = Field(default=False)

    # Change management, requirements & functional sign-off signals
    cm_number: str | None = Field(default=None)
    cm_url: str | None = Field(default=None)
    jira_issue_key: str | None = Field(default=None)
    jira_url: str | None = Field(default=None)
    jira_ac_status: str = Field(default="UNVERIFIED")
    jira_ac_summary: str | None = Field(default=None)
    functional_signoff_status: str = Field(default="UNVERIFIED")
    functional_signoff_note: str | None = Field(default=None)
    functional_signoff_stale: bool = Field(default=False)

    # Risk, schema, auth & freeze signals
    claimed_low_risk: bool = Field(default=False)
    has_breaking_change: bool = Field(default=False)
    auth_scope_changed: bool = Field(default=False)
    removed_fields: list[str] = Field(default_factory=list)
    unauthenticated_mutating_endpoints: list[str] = Field(default_factory=list)
    in_change_freeze: bool = Field(default=False)
    emergency_exception: bool = Field(default=False)

    # API, blast-radius & consumer governance signals
    consumer_impact_assessed: bool = Field(default=False)
    api_version_bumped: bool = Field(default=False)
    api_owner_approved: bool = Field(default=False)
    downstream_consumers: list[str] = Field(default_factory=list)
    known_consumers_count: int | None = Field(default=None, ge=0)
    production_traffic_share_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    impact_rating: str | None = Field(default=None)
    possible_consequences: list[str] = Field(default_factory=list)
    affected_domains: list[str] = Field(default_factory=list)
    runbook_links: list[dict[str, str]] = Field(default_factory=list)
    hotspot_detected: bool = Field(default=False)

    # Build, test & coverage signals
    jenkins_build_status: str = Field(default="UNVERIFIED")
    schema_analysis_status: str = Field(default="UNVERIFIED")
    ast_analysis_status: str = Field(default="UNVERIFIED")
    unit_tests_passed: bool | None = Field(default=None)
    integration_tests_passed: bool | None = Field(default=None)
    automation_coverage_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    line_coverage_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    baseline_approvals_avg: float | None = Field(default=None, ge=0.0)
    baseline_requires_integration_tests: bool = Field(default=False)

    # Historical incidents & RCAs
    known_incidents: list[dict[str, Any]] = Field(default_factory=list)

    # Extra/unmodeled fields only
    extra_context: dict[str, Any] = Field(default_factory=dict)


class PolicyThresholds(BaseModel):
    hold_score: int = Field(default=70, ge=0, le=100)
    conditions_score: int = Field(default=35, ge=0, le=100)


class PolicyWeights(BaseModel):
    breaking_change: int = Field(default=40, ge=0)
    governance_gap: int = Field(default=25, ge=0)
    codeowners_gap: int = Field(default=15, ge=0)
    incident_similarity: int = Field(default=10, ge=0)
    hotspot: int = Field(default=5, ge=0)
    freeze_window_violation: int = Field(default=25, ge=0)
    unauthenticated_mutating_endpoint: int = Field(default=30, ge=0)
    missing_rollback_plan: int = Field(default=20, ge=0)


class FreezeWindow(BaseModel):
    name: str
    start_date: str
    end_date: str


class PolicyRule(BaseModel):
    id: str
    description: str
    severity: Literal["BLOCK", "ADVISORY"] = "BLOCK"
    environments: list[str] = Field(default_factory=list)
    blocked_change_types: list[str] = Field(default_factory=list)
    freeze_active: bool = False
    allow_emergency_bypass: bool = True
    api_methods: list[str] = Field(default_factory=list)
    min_approvals: int = Field(default=0, ge=0)
    require_rollback_plan: bool = False
    min_affected_services: int | None = Field(default=None, ge=1)
    llm_advisory_enabled: bool = False


class PolicyConfig(BaseModel):
    policy_version: str = "0.1.0"
    policy_name: str = "enterprise-itsm-api-baseline"
    thresholds: PolicyThresholds = Field(default_factory=PolicyThresholds)
    weights: PolicyWeights = Field(default_factory=PolicyWeights)
    freeze_windows: list[FreezeWindow] = Field(default_factory=list)
    reference_links: list[ReferenceLink] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(default_factory=list)


class RuleResult(BaseModel):
    rule_id: str
    severity: Literal["BLOCK", "ADVISORY"]
    triggered: bool
    reason: str
    remediation: str | None = None


class DecisionOutcome(BaseModel):
    change_id: str
    title: str = ""
    environment: str = "staging"
    application: str = "Unspecified Service"
    policy_name: str
    policy_version: str
    status: DecisionStatus
    recommendation_posture: RecommendationPosture = RecommendationPosture.PROCEED
    enforced: bool = False
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_tier: RiskTier = RiskTier.LOW
    signal_match_confidence_pct: int = Field(default=100, ge=0, le=100)
    evidence_quality: str = "HIGH"
    deterministic_block: bool
    drift_flags: list[str] = Field(default_factory=list)
    advisory_flags: list[str] = Field(default_factory=list)
    risk_contributions: list[RiskContribution] = Field(default_factory=list)
    remediation_actions: list[str] = Field(default_factory=list)
    what_if_transitions: list[WhatIfTransition] = Field(default_factory=list)
    signal_statuses: dict[str, VerificationStatus] = Field(default_factory=dict)
    file_diffs: list[FileDiffSummary] = Field(default_factory=list)
    changed_files: list[str] = Field(default_factory=list)
    affected_services: list[str] = Field(default_factory=list)
    removed_fields: list[str] = Field(default_factory=list)
    auth_scope_changed: bool = False
    touched_manifests: list[str] = Field(default_factory=list)
    ai_configs_touched: list[str] = Field(default_factory=list)
    downstream_consumers: list[str] = Field(default_factory=list)
    known_consumers_count: int = 0
    affected_services_count: int = 0
    production_traffic_share_pct: float | None = None
    impact_rating: str = "LOW"
    possible_consequences: list[str] = Field(default_factory=list)
    affected_domains: list[str] = Field(default_factory=list)
    matched_incidents: list[IncidentMatch] = Field(default_factory=list)
    reference_links: list[ReferenceLink] = Field(default_factory=list)
    executive_summary: str | None = None
    llm_summary: str | None = None
    rule_results: list[RuleResult] = Field(default_factory=list)
    audit_trail: AuditTrail | None = None