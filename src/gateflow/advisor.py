from __future__ import annotations

from gateflow.models import ChangeRequest, DecisionOutcome, DecisionStatus, RuleResult


class RuleBasedSummaryAdvisor:
    """100% offline deterministic narrative synthesizer (zero network calls)."""

    def evaluate_change(
        self, request: ChangeRequest, triggered_rules: list[RuleResult]
    ) -> str:
        if not triggered_rules:
            return f"No advisory flags triggered for {request.change_id}."

        parts: list[str] = [
            f"GateFlow recommends holding {request.change_id} for targeted review before {request.environment} promotion."
        ]
        if request.claimed_low_risk and (request.has_breaking_change or request.removed_fields):
            removed_str = (
                ", ".join(f"`{f}`" for f in request.removed_fields)
                if request.removed_fields
                else "breaking schema fields"
            )
            parts.append(
                f"This change modifies/removes {removed_str} while classified as Low Risk and lacks required governance approvals."
            )
        if request.known_incidents:
            top_inc = request.known_incidents[0]
            inc_id = top_inc.get("incident_id") or top_inc.get("id") or "prior incident"
            parts.append(
                f"Historical incident evidence ({inc_id}) indicates elevated outage probability."
            )
        return " ".join(parts)

    def build_executive_summary(self, outcome: DecisionOutcome) -> str:
        """Build a concise, grounded executive summary from verified deterministic outputs."""
        paragraphs: list[str] = []

        if outcome.removed_fields:
            removed_list = ", ".join(f"`{f}`" for f in outcome.removed_fields)
            paragraphs.append(
                f"This change introduces a schema-breaking modification to {outcome.application} "
                f"by removing field {removed_list}."
            )
        else:
            paragraphs.append(
                f"This change modifies {outcome.affected_services_count} service(s) in "
                f"{outcome.application} ({outcome.environment}) with risk score {outcome.risk_score}/100."
            )

        has_low_risk_drift = any(
            flag.startswith(
                (
                    "DRIFT-001-LOW-RISK-BREAKING-DIFF",
                    "DRIFT-005-MUTATING-METHOD-LOW-RISK",
                )
            )
            for flag in outcome.drift_flags
        )
        has_auth_low_risk_drift = any(
            flag.startswith("DRIFT-003-AUTH-IAM-DRIFT") and "claimed_low_risk=True" in flag
            for flag in outcome.drift_flags
        )

        if outcome.drift_flags:
            if has_low_risk_drift or has_auth_low_risk_drift:
                paragraphs.append(
                    "The change was declared as low risk; however, deterministic diff and policy "
                    "checks detected conflicting risk signals requiring review."
                )
            else:
                paragraphs.append(
                    f"Deterministic evaluation flagged {len(outcome.drift_flags)} drift/governance "
                    "discrepancy item(s) requiring verification before promotion."
                )
        elif outcome.advisory_flags:
            paragraphs.append(
                f"Policy evaluation flagged {len(outcome.advisory_flags)} advisory item(s) "
                "requiring reviewer verification before promotion."
            )
        else:
            paragraphs.append(
                "Observed diff, ownership, and governance signals align with declared change intent."
            )

        if outcome.matched_incidents:
            top = outcome.matched_incidents[0]
            inc_desc = top.summary or top.event or "prior service disruption"
            paragraphs.append(
                f"A similar change pattern previously resulted in {inc_desc} ({top.incident_id})."
            )

        if outcome.status == DecisionStatus.BLOCKED:
            paragraphs.append(
                "GateFlow recommends pausing promotion until blocking governance controls and "
                "validation evidence are resolved."
            )
        elif outcome.status == DecisionStatus.REVIEW_REQUIRED:
            paragraphs.append(
                "GateFlow recommends targeted reviewer verification before completing promotion."
            )
        else:
            paragraphs.append(
                "No blocking policy violations or unresolved drift findings were detected."
            )

        return "\n\n".join(paragraphs)