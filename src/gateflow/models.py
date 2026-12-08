from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class DecisionStatus(str, Enum):
    APPROVED = "APPROVED"
    BLOCKED = "BLOCKED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


class ChangeRequest(BaseModel):
    change_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    environment: str = Field(default="prod")
    change_type: str = Field(default="normal")
    api_method: str | None = Field(default=None)
    api_endpoint: str | None = Field(default=None)
    affected_services: list[str] = Field(default_factory=list)
    approvals_count: int = Field(default=0, ge=0)
    has_rollback_plan: bool = Field(default=False)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PolicyRule(BaseModel):
    id: str
    description: str
    severity: Literal["BLOCK", "ADVISORY"] = "BLOCK"
    environments: list[str] = Field(default_factory=list)
    blocked_change_types: list[str] = Field(default_factory=list)
    freeze_active: bool = False
    api_methods: list[str] = Field(default_factory=list)
    min_approvals: int = Field(default=0, ge=0)
    require_rollback_plan: bool = False
    min_affected_services: int | None = Field(default=None, ge=1)
    llm_advisory_enabled: bool = False


class PolicyConfig(BaseModel):
    policy_version: str = "0.1.0"
    policy_name: str = "default"
    rules: list[PolicyRule] = Field(default_factory=list)


class RuleResult(BaseModel):
    rule_id: str
    severity: Literal["BLOCK", "ADVISORY"]
    triggered: bool
    reason: str


class DecisionOutcome(BaseModel):
    change_id: str
    policy_name: str
    policy_version: str
    status: DecisionStatus
    deterministic_block: bool
    advisory_flags: list[str] = Field(default_factory=list)
    llm_summary: str | None = None
    rule_results: list[RuleResult] = Field(default_factory=list)