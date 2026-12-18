from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from gateflow.advisor import RuleBasedSummaryAdvisor
from gateflow.engine import PolicyEngine
from gateflow.models import ChangeRequest, DecisionOutcome, DecisionStatus, PolicyConfig


def load_policy(policy_path: Path) -> PolicyConfig:
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8-sig"))
    return PolicyConfig.model_validate(raw or {})


def load_change_request(input_path: Path) -> ChangeRequest:
    raw = json.loads(input_path.read_text(encoding="utf-8-sig"))
    return ChangeRequest.model_validate(raw)


def format_text(outcome: DecisionOutcome) -> str:
    gate_line = (
        "ENFORCED POLICY GATE (Non-zero exit on BLOCKED)"
        if outcome.enforced
        else "NON-BLOCKING RECOMMENDATION (Pipeline Exit 0)"
    )
    lines: list[str] = [
        "=" * 86,
        "GateFlow Change Intelligence Report",
        "=" * 86,
        f"Change:        {outcome.change_id}",
        f"Title:         {outcome.title}",
        f"Environment:   {outcome.environment}",
        f"Application:   {outcome.application}",
        f"Gate Posture:  {gate_line}",
        f"Verdict:       {outcome.status.value}",
        "",
        "RELEASE RECOMMENDATION",
        "-" * 47,
        f"⚠️  {outcome.recommendation_posture.value} (Advisory Only)",
        "",
        f"Risk Score:              {outcome.risk_score}/100 ({outcome.risk_tier.value})",
        f"Signal Match Confidence: {outcome.signal_match_confidence_pct}%",
    ]
    if outcome.llm_summary:
        lines.extend(["", "Recommendation:", outcome.llm_summary])

    if outcome.executive_summary:
        lines.extend(
            [
                "",
                "=" * 86,
                "EXECUTIVE SUMMARY",
                "=" * 86,
                outcome.executive_summary,
            ]
        )

    total_add = sum(fd.additions for fd in outcome.file_diffs)
    total_del = sum(fd.deletions for fd in outcome.file_diffs)
    lines.extend(
        [
            "",
            "=" * 86,
            "CODE CHANGES SUMMARY",
            "=" * 86,
            f"Files Changed: {len(outcome.file_diffs)} (+{total_add} / -{total_del} lines)",
        ]
    )
    for idx, fd in enumerate(outcome.file_diffs, start=1):
        owners_str = ", ".join(fd.owners) if fd.owners else "Unassigned"
        lines.extend(
            [
                "",
                f"{idx}. {fd.path} [{fd.change_type} | +{fd.additions} / -{fd.deletions}]",
                f"   Category: {fd.category}",
                f"   Owner(s): {owners_str}",
            ]
        )
        if fd.highlights:
            lines.append("   Changes:")
            for h in fd.highlights:
                lines.append(f"   - {h}")

    breaking_desc = (
        f"{len(outcome.removed_fields)} removed field ({', '.join(outcome.removed_fields)})"
        if outcome.removed_fields
        else ("Yes" if any("breaking" in c.factor.lower() for c in outcome.risk_contributions) else "None")
    )
    lines.extend(
        [
            "",
            "Detected Scope:",
            f"- Services: {', '.join(outcome.affected_services) if outcome.affected_services else 'N/A'}",
            f"- Breaking Changes: {breaking_desc}",
            f"- Auth / IAM Changes: {'Yes' if outcome.auth_scope_changed else 'None'}",
            f"- Manifests Touched: {', '.join(outcome.touched_manifests) if outcome.touched_manifests else 'None'}",
            f"- AI / MCP Configs Touched: {', '.join(outcome.ai_configs_touched) if outcome.ai_configs_touched else 'None'}",
            "",
            "=" * 86,
            "LIKELY BUSINESS IMPACT",
            "=" * 86,
            f"Impact Rating: {outcome.impact_rating}",
        ]
    )
    if outcome.possible_consequences:
        lines.extend(["", "Possible Consequences:"])
        for c in outcome.possible_consequences:
            lines.append(f"- {c}")

    if outcome.affected_domains:
        lines.extend(["", "Affected Domains:"])
        for d in outcome.affected_domains:
            lines.append(f"- {d}")

    traffic_str = (
        f"{outcome.production_traffic_share_pct:.0f}%"
        if outcome.production_traffic_share_pct is not None
        else "N/A"
    )
    lines.extend(
        [
            "",
            "Blast Radius:",
            f"Services: {outcome.affected_services_count}",
            f"Known Consumers: {outcome.known_consumers_count}",
            f"Production Traffic Share: {traffic_str}",
        ]
    )

    triggered = [r for r in outcome.rule_results if r.triggered]
    if triggered:
        lines.extend(
            [
                "",
                "=" * 86,
                "WHY GATEFLOW FLAGGED THIS CHANGE",
                "=" * 86,
            ]
        )
        for idx, r in enumerate(triggered, start=1):
            if idx > 1:
                lines.append("-" * 48)
            lines.extend(
                [
                    f"[{idx}] {r.rule_id}",
                    f"Severity: {r.severity}",
                    f"Assessment: {r.reason}",
                ]
            )

    if outcome.risk_contributions:
        lines.extend(
            [
                "",
                "=" * 86,
                "RISK CONTRIBUTION BREAKDOWN",
                "=" * 86,
            ]
        )
        for c in outcome.risk_contributions:
            lines.append(f"+{c.points} {c.factor}")
        lines.extend(["", f"Total Risk Score: {outcome.risk_score}/100"])

    lines.extend(
        [
            "",
            "=" * 86,
            "HISTORICAL INTELLIGENCE",
            "=" * 86,
            f"Similar Incidents Found: {len(outcome.matched_incidents)}",
        ]
    )
    for inc in outcome.matched_incidents:
        lines.extend(["", inc.incident_id, "-" * 32])
        if inc.event:
            lines.extend(["Event:", inc.event, ""])
        if inc.observed_cause:
            lines.extend(["Observed Cause:", inc.observed_cause, ""])
        lines.extend(["Pattern Similarity:", f"{inc.similarity_pct}%", ""])
        if inc.outcome:
            lines.extend(["Outcome:", inc.outcome, ""])
        if inc.postmortem_url:
            lines.extend(["Resolution Link:", inc.postmortem_url, ""])
        lines.extend(["Confidence:", inc.confidence])

    lines.extend(
        [
            "",
            "=" * 86,
            "SIGNAL VERIFICATION",
            "=" * 86,
        ]
    )
    for sig, st in outcome.signal_statuses.items():
        lines.append(f"{sig:<26} {st.value}")
    lines.extend(["", "Overall Evidence Quality:", outcome.evidence_quality])

    if outcome.remediation_actions:
        lines.extend(
            [
                "",
                "=" * 86,
                "RECOMMENDED ACTIONS",
                "=" * 86,
                "Suggested Before Production Promotion:",
                "",
            ]
        )
        for act in outcome.remediation_actions:
            lines.extend([f"□ {act}", ""])

    if outcome.what_if_transitions:
        lines.extend(
            [
                "",
                "=" * 86,
                "WHAT WOULD CHANGE THE RECOMMENDATION?",
                "=" * 86,
                "Current:",
                outcome.recommendation_posture.value,
            ]
        )
        for tr in outcome.what_if_transitions:
            lines.extend(
                [
                    "",
                    f"{tr.label}:",
                    f"{tr.resulting_posture} ({tr.resulting_score}/100)",
                ]
            )

    if outcome.reference_links:
        lines.extend(
            [
                "",
                "=" * 86,
                "REFERENCE LINKS & POLICIES",
                "=" * 86,
            ]
        )
        for link in outcome.reference_links:
            suffix = f" ({link.note})" if link.note else ""
            lines.append(f"- {link.title}: {link.url}{suffix}")

    if outcome.audit_trail:
        at = outcome.audit_trail
        lines.extend(
            [
                "",
                "=" * 86,
                "AUDIT TRAIL",
                "=" * 86,
                "Policy Evaluated:",
                at.policy_evaluated,
                "",
                "Commit:",
                at.commit_sha,
                "",
                "Evidence Digest:",
                at.evidence_digest,
                "",
                "Analysis Engine:",
                at.analysis_engine,
            ]
        )

    lines.extend(["", "End of Report."])
    return "\n".join(lines)


def format_markdown(outcome: DecisionOutcome) -> str:
    lines: list[str] = [
        f"## GateFlow Change Intelligence Report: `{outcome.change_id}`",
        "",
        f"- **Verdict:** `{outcome.status.value}`",
        f"- **Recommendation Posture:** `{outcome.recommendation_posture.value}`",
        f"- **Risk Score / Tier:** `{outcome.risk_score}/100` (`{outcome.risk_tier.value}`)",
        f"- **Signal Match Confidence:** `{outcome.signal_match_confidence_pct}%` (`{outcome.evidence_quality}`)",
        f"- **Deterministic Block:** `{outcome.deterministic_block}`",
        f"- **Policy:** `{outcome.policy_name}` (`v{outcome.policy_version}`)",
    ]

    if outcome.executive_summary:
        lines.extend(["", "### Executive Summary", outcome.executive_summary])

    if outcome.llm_summary:
        lines.extend(["", "### Recommendation", outcome.llm_summary])

    if outcome.drift_flags:
        lines.extend(["", "### Drift Flags"])
        lines.extend(f"- {flag}" for flag in outcome.drift_flags)

    if outcome.advisory_flags:
        lines.extend(["", "### Advisory Flags"])
        lines.extend(f"- {flag}" for flag in outcome.advisory_flags)

    if outcome.risk_contributions:
        lines.extend(["", "### Risk Contribution Breakdown"])
        for c in outcome.risk_contributions:
            lines.append(f"- **+{c.points} pts** — {c.factor}")

    if outcome.matched_incidents:
        lines.extend(["", "### Historical Intelligence"])
        for inc in outcome.matched_incidents:
            lines.append(
                f"- **{inc.incident_id}** ({inc.similarity_pct}% similarity): {inc.summary}"
            )

    if outcome.signal_statuses:
        lines.extend(["", "### Signal Verification"])
        for sig, status in outcome.signal_statuses.items():
            lines.append(f"- `{sig}`: `{status.value}`")

    if outcome.remediation_actions:
        lines.extend(["", "### Recommended Actions"])
        lines.extend(f"- [ ] {action}" for action in outcome.remediation_actions)

    if outcome.what_if_transitions:
        lines.extend(["", "### What Would Change the Recommendation?"])
        for tr in outcome.what_if_transitions:
            lines.append(
                f"- {tr.label} -> `{tr.resulting_score}/100` (`{tr.resulting_posture}`)"
            )

    if outcome.audit_trail:
        at = outcome.audit_trail
        lines.extend(
            [
                "",
                "### Audit Trail",
                f"- **Policy Evaluated:** `{at.policy_evaluated}`",
                f"- **Commit:** `{at.commit_sha}`",
                f"- **Evidence Digest:** `{at.evidence_digest}`",
                f"- **Engine:** `{at.analysis_engine}`",
            ]
        )

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gateflow",
        description="Evaluate an offline change.json payload against a deterministic governance policy.",
    )
    parser.add_argument(
        "--policy", required=True, type=Path, help="Path to policy YAML file"
    )
    parser.add_argument(
        "--input", required=True, type=Path, help="Path to offline change.json file"
    )
    parser.add_argument(
        "--format",
        choices=["text", "markdown", "json"],
        default="text",
        help="Output format: text report, markdown brief, or full JSON",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path to save the generated report",
    )
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="Return exit code 1 when outcome is BLOCKED (default is non-blocking advisory exit 0)",
    )
    parser.add_argument(
        "--no-advisory",
        action="store_true",
        help="Disable offline advisory narrative generation",
    )
    args = parser.parse_args(argv)

    policy = load_policy(args.policy)
    request = load_change_request(args.input)
    advisor = None if args.no_advisory else RuleBasedSummaryAdvisor()

    engine = PolicyEngine(policy, llm_advisor=advisor, enforce=args.enforce)
    outcome = engine.evaluate(request)

    if args.format == "markdown":
        rendered = format_markdown(outcome)
    elif args.format == "json":
        rendered = outcome.model_dump_json(indent=2)
    else:
        rendered = format_text(outcome)

    print(rendered)
    if args.out is not None:
        args.out.write_text(rendered, encoding="utf-8")

    if args.enforce and outcome.status == DecisionStatus.BLOCKED:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())