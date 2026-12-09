from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any


def _run_git_diff(base_ref: str, head_ref: str) -> tuple[list[str], str]:
    files_cmd = ["git", "diff", "--name-only", f"{base_ref}...{head_ref}"]
    patch_cmd = ["git", "diff", "-U0", f"{base_ref}...{head_ref}"]

    files_proc = subprocess.run(files_cmd, capture_output=True, text=True, check=False)
    patch_proc = subprocess.run(patch_cmd, capture_output=True, text=True, check=False)

    changed_files = [
        line.strip().replace("\\", "/")
        for line in files_proc.stdout.splitlines()
        if line.strip()
    ]
    return changed_files, patch_proc.stdout


def extract_diff_signals(changed_files: list[str], diff_text: str) -> dict[str, Any]:
    affected_services: list[str] = []
    removed_fields: list[str] = []
    auth_scope_changed = False
    has_breaking_change = False

    auth_tokens = ("/auth/", "/iam/", "/rbac/", "/security/", "auth_", "permission")
    field_pattern = re.compile(r"^-\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*:")
    drop_col_pattern = re.compile(r"DROP\s+COLUMN\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE)

    for path in changed_files:
        parts = path.split("/")
        if len(parts) >= 2 and parts[0] in {"services", "apps", "packages"}:
            svc = parts[1]
            if svc not in affected_services:
                affected_services.append(svc)
        if any(tok in path.lower() for tok in auth_tokens):
            auth_scope_changed = True

    for line in diff_text.splitlines():
        if line.startswith("---") or line.startswith("+++"):
            continue
        if line.startswith("-"):
            m_field = field_pattern.match(line)
            if m_field:
                field_name = m_field.group(1)
                if field_name not in removed_fields:
                    removed_fields.append(field_name)
                has_breaking_change = True
            for m_col in drop_col_pattern.finditer(line):
                col_name = m_col.group(1)
                if col_name not in removed_fields:
                    removed_fields.append(col_name)
                has_breaking_change = True

    if not affected_services:
        affected_services = ["core-service"]

    return {
        "affected_services": affected_services,
        "removed_fields": removed_fields,
        "auth_scope_changed": auth_scope_changed,
        "has_breaking_change": has_breaking_change,
    }


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def build_change_payload(
    changed_files: list[str],
    diff_text: str,
    external_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    signals = extract_diff_signals(changed_files, diff_text)
    ext = dict(external_meta or {})

    approvals_raw = os.getenv("APPROVALS_COUNT", str(ext.get("approvals_count", 1)))
    try:
        approvals_count = int(approvals_raw)
    except ValueError:
        approvals_count = 1

    has_rollback = _env_bool(
        "HAS_ROLLBACK_PLAN", bool(ext.get("has_rollback_plan", True))
    )
    claimed_low_risk = _env_bool(
        "CLAIMED_LOW_RISK", bool(ext.get("claimed_low_risk", False))
    )
    consumer_impact_assessed = _env_bool(
        "CONSUMER_IMPACT_ASSESSED", bool(ext.get("consumer_impact_assessed", False))
    )
    api_version_bumped = _env_bool(
        "API_VERSION_BUMPED", bool(ext.get("api_version_bumped", False))
    )
    api_owner_approved = _env_bool(
        "API_OWNER_APPROVED", bool(ext.get("api_owner_approved", False))
    )

    removed_fields = ext.get("removed_fields")
    if not isinstance(removed_fields, list):
        removed_fields = signals["removed_fields"]

    has_breaking_change = bool(
        ext.get("has_breaking_change", signals["has_breaking_change"] or len(removed_fields) > 0)
    )
    auth_scope_changed = bool(
        ext.get("auth_scope_changed", signals["auth_scope_changed"])
    )
    affected_services = ext.get("affected_services")
    if not isinstance(affected_services, list) or not affected_services:
        affected_services = signals["affected_services"]

    return {
        "change_id": os.getenv("CHANGE_ID", str(ext.get("change_id", "CHG-LOCAL-001"))),
        "title": os.getenv(
            "CHANGE_TITLE", str(ext.get("title", "Automated PR change evaluation"))
        ),
        "environment": os.getenv("CHANGE_ENV", str(ext.get("environment", "staging"))),
        "change_type": os.getenv("CHANGE_TYPE", str(ext.get("change_type", "normal"))),
        "api_method": os.getenv("API_METHOD", ext.get("api_method")),
        "api_endpoint": os.getenv("API_ENDPOINT", ext.get("api_endpoint")),
        "affected_services": affected_services,
        "approvals_count": approvals_count,
        "has_rollback_plan": has_rollback,
        "metadata": {
            "claimed_low_risk": claimed_low_risk,
            "has_breaking_change": has_breaking_change,
            "auth_scope_changed": auth_scope_changed,
            "removed_fields": removed_fields,
            "consumer_impact_assessed": consumer_impact_assessed,
            "api_version_bumped": api_version_bumped,
            "api_owner_approved": api_owner_approved,
            "changed_files_count": len(changed_files),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build ChangeRequest JSON from Git diff and optional metadata."
    )
    parser.add_argument("--base", default="HEAD~1", help="Base Git ref for diff")
    parser.add_argument("--head", default="HEAD", help="Head Git ref for diff")
    parser.add_argument("--metadata-file", type=Path, default=None, help="Optional JSON metadata")
    parser.add_argument("--output", type=Path, default=Path("change.json"), help="Output JSON path")
    args = parser.parse_args()

    ext_meta: dict[str, Any] = {}
    if args.metadata_file and args.metadata_file.exists():
        ext_meta = json.loads(args.metadata_file.read_text(encoding="utf-8-sig"))

    changed_files, diff_text = _run_git_diff(args.base, args.head)
    payload = build_change_payload(changed_files, diff_text, ext_meta)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
