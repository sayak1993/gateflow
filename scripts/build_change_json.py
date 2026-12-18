from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

MANIFEST_NAMES = {
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.py",
    "setup.cfg",
    "package.json",
    "package-lock.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "cargo.toml",
}


def _run_git_diff(base_ref: str, head_ref: str) -> tuple[list[str], str, str]:
    rng = f"{base_ref}...{head_ref}"
    files_cmd = ["git", "diff", "--name-only", rng]
    patch_cmd = ["git", "diff", "-U0", rng]
    sha_cmd = ["git", "rev-parse", "--short", head_ref]

    files_proc = subprocess.run(files_cmd, capture_output=True, text=True, check=False)
    patch_proc = subprocess.run(patch_cmd, capture_output=True, text=True, check=False)
    sha_proc = subprocess.run(sha_cmd, capture_output=True, text=True, check=False)

    if files_proc.returncode != 0:
        files_proc = subprocess.run(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", head_ref],
            capture_output=True,
            text=True,
            check=False,
        )
        patch_proc = subprocess.run(
            ["git", "show", "-U0", "--format=", head_ref],
            capture_output=True,
            text=True,
            check=False,
        )

    changed_files = [
        line.strip().replace("\\", "/")
        for line in files_proc.stdout.splitlines()
        if line.strip()
    ]
    sha = (
        sha_proc.stdout.strip()
        if sha_proc.returncode == 0 and sha_proc.stdout.strip()
        else head_ref
    )
    return changed_files, patch_proc.stdout, sha


def _load_diff_file(diff_path: Path) -> tuple[list[str], str]:
    raw_text = diff_path.read_text(encoding="utf-8-sig")
    if diff_path.suffix.lower() == ".json":
        data = json.loads(raw_text)
        if isinstance(data, dict):
            files = [
                str(f).replace("\\", "/")
                for f in data.get("changed_files", [])
                if str(f).strip()
            ]
            patch = str(data.get("diff_text") or data.get("patch") or "")
            return files, patch

    changed_files: list[str] = []
    for line in raw_text.splitlines():
        if line.startswith("+++ b/"):
            path = line[6:].strip().replace("\\", "/")
            if path and path != "/dev/null" and path not in changed_files:
                changed_files.append(path)
        elif line.startswith("--- a/"):
            path = line[6:].strip().replace("\\", "/")
            if path and path != "/dev/null" and path not in changed_files:
                changed_files.append(path)
    return changed_files, raw_text


def _detect_touched_manifests(changed_files: list[str]) -> list[str]:
    manifests: list[str] = []
    for path in changed_files:
        base_name = Path(path).name.lower()
        if base_name in MANIFEST_NAMES and path not in manifests:
            manifests.append(path)
    return manifests


def _classify_file_category(path: str, touched_manifests: list[str]) -> str:
    low = path.lower()
    if path in touched_manifests:
        return "Dependency Manifest"
    if any(tok in low for tok in ("schema", "openapi", "swagger", "proto", "migration")):
        return "Schema / Contract"
    if any(tok in low for tok in ("/auth/", "/iam/", "/rbac/", "/security/", "auth_", "permission")):
        return "Auth / IAM"
    if "test" in Path(low).name:
        return "Tests"
    return "Application / Config"


def build_file_diffs(
    changed_files: list[str],
    diff_text: str,
    touched_manifests: list[str],
    required_codeowners: list[str],
    removed_fields: list[str],
) -> list[dict[str, Any]]:
    """Derive lightweight FileDiffSummary-compatible dicts from unified diff hunks."""
    per_file: dict[str, dict[str, Any]] = {
        path: {
            "path": path,
            "change_type": "MODIFIED",
            "category": _classify_file_category(path, touched_manifests),
            "additions": 0,
            "deletions": 0,
            "owners": list(required_codeowners),
            "highlights": [],
        }
        for path in changed_files
    }

    current_file: str | None = None
    last_old_path: str | None = None
    field_pattern = re.compile(r"^-\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*:")
    drop_col_pattern = re.compile(
        r"DROP\s+COLUMN\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE
    )

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_file = None
            last_old_path = None
            continue
        if line.startswith("--- "):
            raw_old = line[4:].strip().replace("\\", "/")
            if raw_old == "/dev/null":
                last_old_path = "/dev/null"
            elif raw_old.startswith("a/"):
                last_old_path = raw_old[2:]
            else:
                last_old_path = raw_old
            continue
        if line.startswith("+++ "):
            raw_new = line[4:].strip().replace("\\", "/")
            if raw_new == "/dev/null":
                if last_old_path and last_old_path in per_file:
                    current_file = last_old_path
                    per_file[current_file]["change_type"] = "DELETED"
                else:
                    current_file = None
            else:
                candidate = raw_new[2:] if raw_new.startswith("b/") else raw_new
                if candidate in per_file:
                    current_file = candidate
                    if last_old_path == "/dev/null":
                        per_file[current_file]["change_type"] = "ADDED"
                else:
                    current_file = None
            continue
        if line.startswith("@@"):
            continue
        if current_file is None:
            continue

        entry = per_file[current_file]
        if line.startswith("+"):
            entry["additions"] += 1
        elif line.startswith("-"):
            entry["deletions"] += 1
            for m_field in field_pattern.finditer(line):
                note = f"Removed field: `{m_field.group(1)}`"
                if note not in entry["highlights"]:
                    entry["highlights"].append(note)
            for m_col in drop_col_pattern.finditer(line):
                note = f"Dropped column: `{m_col.group(1)}`"
                if note not in entry["highlights"]:
                    entry["highlights"].append(note)

    for path, entry in per_file.items():
        if not entry["highlights"]:
            if path in touched_manifests:
                entry["highlights"].append("Updated dependency manifest")
            elif any(f in diff_text for f in removed_fields) and removed_fields:
                entry["highlights"].append("Diff contains schema/field removals")
            else:
                entry["highlights"].append(
                    f"Modified {path} (+{entry['additions']} / -{entry['deletions']})"
                )

    return [per_file[p] for p in changed_files]


def _scan_local_consumers(
    repo_root: Path,
    changed_files: list[str],
    affected_services: list[str],
    consumers_file: Path | None = None,
) -> list[str]:
    """Derive downstream consumers from an optional local consumer map or repo scan."""
    discovered: list[str] = []

    candidate_maps: list[Path] = []
    if consumers_file:
        candidate_maps.append(consumers_file)
    for default_rel in (
        "consumers.json",
        "config/consumers.json",
        "policies/consumers.json",
    ):
        p = repo_root / default_rel
        if p.exists() and p not in candidate_maps:
            candidate_maps.append(p)

    targets = {
        *(f.lower() for f in changed_files),
        *(s.lower() for s in affected_services),
    }

    for map_path in candidate_maps:
        if not map_path.exists():
            continue
        data = json.loads(map_path.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            for key, consumers in data.items():
                if str(key).lower() in targets and isinstance(consumers, list):
                    for c in consumers:
                        s = str(c).strip()
                        if s and s not in discovered:
                            discovered.append(s)

    if not discovered and changed_files:
        tokens = {
            s.lower()
            for s in affected_services
            if s.lower() not in {"core-service", "app", "src"}
        }
        for f in changed_files:
            stem = Path(f).stem.lower()
            if len(stem) >= 4:
                tokens.add(stem)

        if tokens:
            for ext in ("*.py", "*.ts", "*.tsx", "*.js", "*.java"):
                for src_file in repo_root.rglob(ext):
                    if any(
                        part in {".venv", "venv", "node_modules", ".git", "__pycache__"}
                        for part in src_file.parts
                    ):
                        continue
                    rel_posix = src_file.relative_to(repo_root).as_posix()
                    if rel_posix in changed_files:
                        continue
                    try:
                        content = src_file.read_text(
                            encoding="utf-8", errors="ignore"
                        ).lower()
                    except OSError:
                        continue
                    if any(tok in content for tok in tokens):
                        svc_guess = (
                            src_file.relative_to(repo_root).parts[1]
                            if len(src_file.relative_to(repo_root).parts) >= 2
                            and src_file.relative_to(repo_root).parts[0]
                            in {"services", "apps", "packages"}
                            else rel_posix
                        )
                        if svc_guess not in discovered:
                            discovered.append(svc_guess)
                    if len(discovered) >= 15:
                        break
                if len(discovered) >= 15:
                    break

    return discovered


def extract_diff_signals(changed_files: list[str], diff_text: str) -> dict[str, Any]:
    affected_services: list[str] = []
    removed_fields: list[str] = []
    auth_scope_changed = False
    has_breaking_change = False

    auth_tokens = ("/auth/", "/iam/", "/rbac/", "/security/", "auth_", "permission")
    field_pattern = re.compile(r"^-\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*:")
    drop_col_pattern = re.compile(
        r"DROP\s+COLUMN\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE
    )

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


def _env_opt_bool(name: str, default: bool | None) -> bool | None:
    val = os.getenv(name)
    if val is None or not val.strip():
        return default
    low = val.strip().lower()
    if low in {"1", "true", "yes", "on", "pass", "passed"}:
        return True
    if low in {"0", "false", "no", "off", "fail", "failed"}:
        return False
    return default


def _env_float(name: str, default: float | None) -> float | None:
    val = os.getenv(name)
    if val is None or not val.strip():
        return default
    try:
        return float(val.strip())
    except ValueError:
        return default


def _str_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x) for x in val if str(x).strip()]
    if isinstance(val, str) and val.strip():
        return [part.strip() for part in val.split(",") if part.strip()]
    return []


def build_change_payload(
    changed_files: list[str],
    diff_text: str,
    external_meta: dict[str, Any] | None = None,
    incidents_list: list[dict[str, Any]] | None = None,
    repo_root: Path | None = None,
    consumers_file: Path | None = None,
    commit_sha: str = "HEAD",
) -> dict[str, Any]:
    signals = extract_diff_signals(changed_files, diff_text)
    ext = dict(external_meta or {})
    root = repo_root or Path.cwd()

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
    in_change_freeze = _env_bool(
        "IN_CHANGE_FREEZE", bool(ext.get("in_change_freeze", False))
    )
    emergency_exception = _env_bool(
        "EMERGENCY_EXCEPTION", bool(ext.get("emergency_exception", False))
    )
    functional_signoff_stale = _env_bool(
        "FUNCTIONAL_SIGNOFF_STALE", bool(ext.get("functional_signoff_stale", False))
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
    hotspot_detected = _env_bool(
        "HOTSPOT_DETECTED", bool(ext.get("hotspot_detected", False))
    )

    unit_tests_passed = _env_opt_bool(
        "UNIT_TESTS_PASSED",
        ext.get("unit_tests_passed")
        if isinstance(ext.get("unit_tests_passed"), bool)
        else None,
    )
    integration_tests_passed = _env_opt_bool(
        "INTEGRATION_TESTS_PASSED",
        ext.get("integration_tests_passed")
        if isinstance(ext.get("integration_tests_passed"), bool)
        else None,
    )

    removed_fields = _str_list(ext.get("removed_fields")) or signals["removed_fields"]
    has_breaking_change = bool(
        ext.get(
            "has_breaking_change",
            signals["has_breaking_change"] or bool(removed_fields),
        )
    )
    auth_scope_changed = bool(
        ext.get("auth_scope_changed", signals["auth_scope_changed"])
    )

    affected_services = (
        _str_list(ext.get("affected_services")) or signals["affected_services"]
    )
    touched_manifests = _detect_touched_manifests(changed_files)
    approver_roles = _str_list(
        os.getenv("APPROVER_ROLES", ext.get("approver_roles", []))
    )
    required_codeowners = _str_list(
        os.getenv("REQUIRED_CODEOWNERS", ext.get("required_codeowners", []))
    )
    actual_approvers = _str_list(
        os.getenv("ACTUAL_APPROVERS", ext.get("actual_approvers", []))
    )

    file_diffs = (
        ext["file_diffs"]
        if isinstance(ext.get("file_diffs"), list) and ext["file_diffs"]
        else build_file_diffs(
            changed_files=changed_files,
            diff_text=diff_text,
            touched_manifests=touched_manifests,
            required_codeowners=required_codeowners,
            removed_fields=removed_fields,
        )
    )

    downstream_consumers = _str_list(
        os.getenv("DOWNSTREAM_CONSUMERS", ext.get("downstream_consumers", []))
    )
    if not downstream_consumers:
        downstream_consumers = _scan_local_consumers(
            repo_root=root,
            changed_files=changed_files,
            affected_services=affected_services,
            consumers_file=consumers_file,
        )

    title = os.getenv(
        "CHANGE_TITLE", str(ext.get("title", "Automated offline change evaluation"))
    )
    ticket_match = re.search(r"\b([A-Z]{2,10}-\d+)\b", title)
    jira_issue_key = (
        os.getenv("JIRA_ISSUE_KEY")
        or os.getenv("LINKED_TICKET")
        or ext.get("jira_issue_key")
        or ext.get("linked_ticket")
        or (ticket_match.group(1) if ticket_match else None)
    )
    cm_number = os.getenv("CM_NUMBER", ext.get("cm_number"))
    jira_ac_status = os.getenv(
        "JIRA_AC_STATUS", str(ext.get("jira_ac_status", "UNVERIFIED"))
    )
    jira_ac_summary = os.getenv("JIRA_AC_SUMMARY", ext.get("jira_ac_summary"))
    functional_signoff_status = os.getenv(
        "FUNCTIONAL_SIGNOFF_STATUS",
        str(ext.get("functional_signoff_status", "UNVERIFIED")),
    )
    functional_signoff_note = os.getenv(
        "FUNCTIONAL_SIGNOFF_NOTE", ext.get("functional_signoff_note")
    )

    line_coverage_pct = _env_float("LINE_COVERAGE_PCT", ext.get("line_coverage_pct"))
    automation_coverage_pct = _env_float(
        "AUTOMATION_COVERAGE_PCT", ext.get("automation_coverage_pct")
    )
    traffic_share_pct = _env_float(
        "PRODUCTION_TRAFFIC_SHARE_PCT", ext.get("production_traffic_share_pct")
    )

    known_incidents: list[dict[str, Any]] = []
    for item in [
        *(
            ext.get("known_incidents")
            if isinstance(ext.get("known_incidents"), list)
            else []
        ),
        *(incidents_list or []),
    ]:
        if isinstance(item, dict):
            known_incidents.append(item)

    extra_context = ext.get("extra_context")
    if not isinstance(extra_context, dict):
        extra_context = {}

    return {
        "change_id": os.getenv("CHANGE_ID", str(ext.get("change_id", "CHG-LOCAL-001"))),
        "title": title,
        "environment": os.getenv("CHANGE_ENV", str(ext.get("environment", "staging"))),
        "application": os.getenv(
            "APPLICATION_NAME", str(ext.get("application", affected_services[0]))
        ),
        "change_type": os.getenv("CHANGE_TYPE", str(ext.get("change_type", "normal"))),
        "commit_sha": os.getenv("COMMIT_SHA", str(ext.get("commit_sha", commit_sha))),
        "target_date": os.getenv("TARGET_DATE", ext.get("target_date")),
        "api_method": os.getenv("API_METHOD", ext.get("api_method")),
        "api_endpoint": os.getenv("API_ENDPOINT", ext.get("api_endpoint")),
        "affected_services": affected_services,
        "changed_files": changed_files,
        "file_diffs": file_diffs,
        "touched_manifests": touched_manifests,
        "ai_configs_touched": _str_list(ext.get("ai_configs_touched", [])),
        "approvals_count": approvals_count,
        "approver_roles": approver_roles,
        "required_codeowners": required_codeowners,
        "actual_approvers": actual_approvers,
        "has_rollback_plan": has_rollback,
        "cm_number": cm_number,
        "cm_url": ext.get("cm_url"),
        "jira_issue_key": jira_issue_key,
        "jira_url": ext.get("jira_url"),
        "jira_ac_status": jira_ac_status,
        "jira_ac_summary": jira_ac_summary,
        "functional_signoff_status": functional_signoff_status,
        "functional_signoff_note": functional_signoff_note,
        "functional_signoff_stale": functional_signoff_stale,
        "claimed_low_risk": claimed_low_risk,
        "has_breaking_change": has_breaking_change,
        "auth_scope_changed": auth_scope_changed,
        "removed_fields": removed_fields,
        "in_change_freeze": in_change_freeze,
        "emergency_exception": emergency_exception,
        "consumer_impact_assessed": consumer_impact_assessed,
        "api_version_bumped": api_version_bumped,
        "api_owner_approved": api_owner_approved,
        "downstream_consumers": downstream_consumers,
        "known_consumers_count": ext.get("known_consumers_count"),
        "production_traffic_share_pct": traffic_share_pct,
        "impact_rating": ext.get("impact_rating"),
        "possible_consequences": _str_list(ext.get("possible_consequences", [])),
        "affected_domains": _str_list(ext.get("affected_domains", [])),
        "runbook_links": ext.get("runbook_links", []),
        "hotspot_detected": hotspot_detected,
        "jenkins_build_status": os.getenv(
            "JENKINS_BUILD_STATUS", str(ext.get("jenkins_build_status", "UNVERIFIED"))
        ),
        "schema_analysis_status": str(ext.get("schema_analysis_status", "UNVERIFIED")),
        "ast_analysis_status": str(ext.get("ast_analysis_status", "UNVERIFIED")),
        "unit_tests_passed": unit_tests_passed,
        "integration_tests_passed": integration_tests_passed,
        "automation_coverage_pct": automation_coverage_pct,
        "line_coverage_pct": line_coverage_pct,
        "known_incidents": known_incidents,
        "extra_context": extra_context,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build offline ChangeRequest JSON from local Git diff and optional metadata."
    )
    parser.add_argument("--base", default="HEAD~1", help="Base Git ref for diff")
    parser.add_argument("--head", default="HEAD", help="Head Git ref for diff")
    parser.add_argument(
        "--diff-file",
        type=Path,
        default=None,
        help="Optional saved unified diff/patch or diff JSON file",
    )
    parser.add_argument(
        "--metadata-file", type=Path, default=None, help="Optional JSON metadata"
    )
    parser.add_argument(
        "--incidents-file",
        type=Path,
        default=None,
        help="Optional local incidents.json file",
    )
    parser.add_argument(
        "--consumers-file",
        type=Path,
        default=None,
        help="Optional local consumer mapping JSON file",
    )
    parser.add_argument(
        "--output", type=Path, default=Path("change.json"), help="Output JSON path"
    )
    args = parser.parse_args()

    ext_meta: dict[str, Any] = {}
    if args.metadata_file and args.metadata_file.exists():
        ext_meta = json.loads(args.metadata_file.read_text(encoding="utf-8-sig"))

    incidents_list: list[dict[str, Any]] = []
    if args.incidents_file and args.incidents_file.exists():
        raw_inc = json.loads(args.incidents_file.read_text(encoding="utf-8-sig"))
        if isinstance(raw_inc, list):
            incidents_list = [x for x in raw_inc if isinstance(x, dict)]
        elif isinstance(raw_inc, dict) and isinstance(raw_inc.get("incidents"), list):
            incidents_list = [x for x in raw_inc["incidents"] if isinstance(x, dict)]

    commit_sha = "HEAD"
    if args.diff_file and args.diff_file.exists():
        changed_files, diff_text = _load_diff_file(args.diff_file)
    else:
        changed_files, diff_text, commit_sha = _run_git_diff(args.base, args.head)

    repo_root = Path(__file__).resolve().parents[1]
    payload = build_change_payload(
        changed_files=changed_files,
        diff_text=diff_text,
        external_meta=ext_meta,
        incidents_list=incidents_list,
        repo_root=repo_root,
        consumers_file=args.consumers_file,
        commit_sha=commit_sha,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())