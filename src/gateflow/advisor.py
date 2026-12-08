from __future__ import annotations

from gateflow.models import ChangeRequest, RuleResult


class RuleBasedSummaryAdvisor:
    """Produces concise, deterministic review notes for triggered ADVISORY rules."""

    def evaluate_change(
        self, request: ChangeRequest, triggered_rules: list[RuleResult]
    ) -> str:
        if not triggered_rules:
            return f"No advisory flags triggered for {request.change_id}."

        notes = [f"{r.rule_id}: {r.reason}" for r in triggered_rules]
        services_text = (
            ", ".join(request.affected_services)
            if request.affected_services
            else "none specified"
        )
        return (
            f"Change {request.change_id} ({request.environment}) requires human review. "
            f"Affected services: {services_text}. Triggers: " + " | ".join(notes)
        )
