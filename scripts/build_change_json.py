from __future__ import annotations

import json
import os
import re
from pathlib import Path

from gateflow.models import ChangeRequest


def infer_claimed_low_risk(title: str, body: str, labels: list[str]) -> bool:
    normalized_labels = {lbl.strip().lower() for lbl in labels}
    if {"risk:low", "low-risk", "chore", "docs"}.intersection(normalized_labels):
        return True

    # Check PR template checkbox: "- [x] Low Risk"
    if re.search(r"-\s*\[x\]\s*low\s*risk", body, flags=re.IGNORECASE):
        return True

    # Check conventional commit non-breaking prefixes (e.g., "chore:", "docs:", "fix:")
    if re.match(r"^(chore|docs|style|refactor)(\(.+\))?:", title.strip(), flags=re.IGNORECASE):
        return True

    return False


def main() -> None:
    title = os.environ.get("PR_TITLE", "")
    body = os.environ.get("PR_BODY", "")
    labels_raw = os.environ.get("PR_LABELS", "")
    labels = [x.strip() for x in labels_raw.split(",") if x.strip()]

    # Technical diff signals (e.g., from oasdiff or git diff inspection)
    has_breaking_change = os.environ.get("HAS_BREAKING_CHANGE", "false").lower() == "true"
    removed_fields = [
        f.strip() for f in os.environ.get("REMOVED_FIELDS", "").split(",") if f.strip()
    ]

    request = ChangeRequest(
        change_id=os.environ.get("CHANGE_ID", "PR-000"),
        title=title or "Automated PR change",
        environment=os.environ.get("TARGET_ENV", "prod"),
        change_type=os.environ.get("CHANGE_TYPE", "normal"),
        api_method=os.environ.get("API_METHOD") or None,
        api_endpoint=os.environ.get("API_ENDPOINT") or None,
        affected_services=[
            s.strip() for s in os.environ.get("AFFECTED_SERVICES", "").split(",") if s.strip()
        ],
        approvals_count=int(os.environ.get("APPROVALS_COUNT", "0")),
        has_rollback_plan=os.environ.get("HAS_ROLLBACK_PLAN", "false").lower() == "true",
        metadata={
            "claimed_low_risk": infer_claimed_low_risk(title, body, labels),
            "has_breaking_change": has_breaking_change,
            "removed_fields": removed_fields,
            "auth_scope_changed": os.environ.get("AUTH_SCOPE_CHANGED", "false").lower() == "true",
        },
    )

    Path("change_request.json").write_text(
        request.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()