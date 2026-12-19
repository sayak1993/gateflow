# gateflow

Deterministic-first release and API governance engine that detects **intent-to-implementation drift** across CI/CD pipelines, pull requests, and engineering specifications.

`gateflow` reconciles what teams *declare* (PR descriptions, risk attestations, and planned Jira, Confluence, or release-note artifacts) against what actually *changed* (`git diff`, OpenAPI schemas, auth/IAM paths, `CODEOWNERS`, and impacted services) before code merges or deploys.

## Key Capabilities

1. **Deterministic Policy Evaluation (`src/gateflow/engine.py`):** Evaluates hard compliance rules (`BLOCK`) and advisory checks (`ADVISORY`)—such as rollback plan readiness, change-freeze windows, destructive API approvals, and multi-service impact—before any narrative step runs. By default, `gateflow` runs in **non-blocking advisory mode (exit code `0`)**; passing `--enforce` enables pipeline blocking (exit code `1`) on `BLOCKED` verdicts.
2. **Cross-Artifact Drift Detection (`src/gateflow/drift.py`):** Identifies contradictions and governance gaps (`DRIFT-001` through `DRIFT-008`) between declared change intent (`claimed_low_risk`, `api_version_bumped`, `consumer_impact_assessed`) and observed reality (`has_breaking_change`, `removed_fields`, `auth_scope_changed`, mutating endpoint exposure, freeze windows, integration test gaps, stale QA sign-off, and `CODEOWNERS` quorum gaps).
3. **Offline Deterministic Summary & Risk Intelligence (`src/gateflow/advisor.py`):** `RuleBasedSummaryAdvisor` always populates a grounded executive summary directly from verified deterministic outputs (removed fields, triggered drift flags, matched historical incidents, and final verdict) without fabricating low-risk claims or unverified incident history.

## Architecture Overview

```text
  Declared Intent                        Observed Reality
  (PR Metadata, Jira,                    (git diff, OpenAPI, CODEOWNERS,
   Confluence, Release Notes)             Auth/IAM Paths, Incidents)
             │                                      │
             └──────────────┬───────────────────────┘
                            ▼
             ┌──────────────────────────────┐
             │  Signal & Payload Builder    │
             │  (build_change_json.py)      │
             └──────────────┬───────────────┘
                            ▼
             ┌──────────────────────────────┐
             │  Deterministic Rule & Drift  │
             │  Engine (engine.py/drift.py) │
             └──────────────┬───────────────┘
                            │
                            ▼
             ┌──────────────────────────────┐
             │  Grounded Executive Summary  │
             │  & What-Ifs (advisor.py)     │
             └──────────────┬───────────────┘
                            │
            ┌───────────────┼───────────────┐
            ▼               ▼               ▼
       [APPROVED]   [REVIEW_REQUIRED]   [BLOCKED]
        (Exit 0)        (Exit 0)      (Exit 0 default /
                                       Exit 1 --enforce)
```

## Quickstart (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -v
python -m gateflow.cli --policy policies\default_itsm_policy.yaml --input samples\chg_502.json --format text
```

## CLI & Pipeline Usage

Generate a structured change payload from a Git diff and metadata file, then evaluate it against a YAML policy:

```powershell
python scripts\build_change_json.py --diff-file sample.diff --metadata-file sample_meta.json --output change.json

# Default non-blocking advisory report (exit code 0)
python -m gateflow.cli --policy policies\default_itsm_policy.yaml --input change.json --format text

# Enforced CI/CD gate (exit code 1 on BLOCKED verdict)
python -m gateflow.cli --policy policies\default_itsm_policy.yaml --input change.json --enforce
```

### Exit Codes & Verdicts

| Verdict | Default (Advisory) | With `--enforce` | Pipeline Behavior |
| :--- | :---: | :---: | :--- |
| `APPROVED` | `0` | `0` | All policy rules and drift invariants pass; merge or deployment proceeds. |
| `REVIEW_REQUIRED` | `0` | `0` | Non-blocking advisory flags triggered; executive summary highlights items for reviewer verification. |
| `BLOCKED` | `0` | `1` | Hard policy or drift violation detected; recommends hold in advisory mode or halts pipeline under `--enforce`. |

## Drift Rules (`DRIFT-001` – `DRIFT-008`)

| Rule ID | Severity | Condition |
| :--- | :---: | :--- |
| `DRIFT-001-LOW-RISK-BREAKING-DIFF` | `BLOCK` | `claimed_low_risk=true` with breaking contract/removed fields. |
| `DRIFT-002-REMOVED-FIELDS-QUORUM` | `BLOCK` | Removed fields lack required approvals, consumer impact assessment, API version bump, or API owner sign-off. |
| `DRIFT-003-AUTH-IAM-DRIFT` | `BLOCK` | `auth_scope_changed=true` with `< 2` approvals or `claimed_low_risk=true`. |
| `DRIFT-004-PROD-GUARDRAIL` | `BLOCK` | Production change during an active freeze window (without emergency exception) or with unauthenticated mutating endpoints. |
| `DRIFT-005-MUTATING-METHOD-LOW-RISK` | `ADVISORY` | Mutating HTTP method (`DELETE`/`PUT`/`PATCH`) marked low-risk without detected breaking diff. |
| `DRIFT-006-INTEGRATION-TEST-GAP` | `ADVISORY` | Integration test suite failed or is missing against baseline expectations. |
| `DRIFT-007-STALE-QA-SIGNOFF` | `ADVISORY` | Functional/QA sign-off predates recent changes (`functional_signoff_stale=true`). |
| `DRIFT-008-CODEOWNERS-QUORUM-GAP` | `ADVISORY` | Required `CODEOWNERS` have not approved the change. |

## Evaluation & Benchmarks (`v0.1.0`)

The repository includes a 100-scenario offline evaluation harness under `benchmarks/` (`dataset_100.json`, `run_benchmark.py`, and frozen baseline outputs `results_v0.1.0.json` / `results_v0.1.0.csv`), plus `scripts/inspect_fn_cases.py` for false-negative analysis:

```powershell
python .\scripts\inspect_fn_cases.py --details
```

> **Known `v0.1.0` Policy-Coverage Gap:** Scenarios `GF-057`, `GF-061`, `GF-063`, `GF-067`, `GF-069`, `GF-073`, and `GF-075` (`C_AUTH_IAM_DRIFT`) have `auth_scope_changed=true` in `prod` with `approvals_count=2` and `claimed_low_risk=false`, so they bypass `DRIFT-003` (`7 × 5 = 35` trial false negatives). This is tracked for dedicated IAM/security approver checks in `v0.2.0`.

## Roadmap

- **v0.1.0 (Current — Tagged):** Git diff signal extraction, metadata reconciliation, YAML policy engine, drift taxonomy (`DRIFT-001`–`DRIFT-008`), additive risk scoring, counterfactual what-if transitions, grounded offline executive summaries, and 100-scenario benchmark baseline.
- **v0.2.0:** Automated signal collectors (`collector.py`), dedicated `prod` Auth/IAM approver enforcement, and pluggable intent connectors for **Jira** issues/acceptance criteria and **Release Notes / PR markdown**.
- **v0.3.0:** **Confluence** Architecture Decision Record (ADR) and design-spec reconciliation against OpenAPI and code diffs.

## Author & Attribution

- **Author:** Sayak De — Senior Business & Systems Analyst (`Randstad Digital LLC`), focused on AI governance, LLM guardrails, REST API/systems architecture, and release automation.
- **ORCID:** https://orcid.org/0009-0001-5390-4375
- **OpenReview:** `~Sayak_De1`
- **LinkedIn:** https://www.linkedin.com/in/sayak-de/

## License

MIT

## Flowchart

```mermaid
flowchart TD
    %% 1. DATA SOURCES
    subgraph SOURCES["1. Input Data Sources"]
        GIT["Git Diff<br/>- Changed file paths -> affected_services<br/>- Removed schema fields -> removed_fields<br/>- Auth/IAM/RBAC path edits -> auth_scope_changed"]
        OAS["OpenAPI / Schema Files<br/>- Mutating endpoints (POST/PUT/PATCH/DELETE)<br/>- Breaking contract changes"]
        ITSM["ITSM / PR / Metadata & Env Vars<br/>- change_id, title, environment, change_type<br/>- approvals_count, actual_approvers, required_codeowners<br/>- claimed_low_risk, consumer_impact_assessed,<br/>  api_version_bumped, api_owner_approved"]
        POL["Governance Policy YAML<br/>(policies/default_itsm_policy.yaml)<br/>- Rollback, change freeze, destructive API,<br/>  multi-service rules & risk weights"]
    end

    %% 2. TRIGGER & SCRIPT EXECUTION POINTS
    subgraph EXEC["2. Trigger & Execution Points (GitHub Actions / Local CLI)"]
        TRIG_PR{{"Trigger A: App / API Pull Request<br/>or Candidate Release"}}
        TRIG_REPO{{"Trigger B: Push / PR to<br/>gateflow Repo"}}

        PYTEST["pytest -v<br/>(tests/test_engine.py, test_mvp1_pipeline.py)"]

        BUILDER["Script Execution #1:<br/>python scripts/build_change_json.py<br/>--diff-file / --metadata-file --output change.json"]

        ARTIFACT[("Single Source of Truth:<br/>change.json<br/>(Validated ChangeRequest Payload)")]

        CLI["Script Execution #2:<br/>python -m gateflow.cli --policy ... --input change.json<br/>(optional: --enforce)"]
    end

    %% 3. GOVERNANCE EVALUATION ENGINE
    subgraph ENGINE["3. Core Evaluation Pipeline (src/gateflow/)"]
        POLICY_EVAL["engine.py: PolicyEngine<br/>Evaluates YAML rules & orchestrates<br/>risk scoring + incident matching"]
        DRIFT_EVAL["drift.py: detect_change_drift()<br/>DRIFT-001 through DRIFT-008<br/>+ What-If counterfactual transitions"]
        GATE_DEC{{"Any BLOCK Rule<br/>Triggered?"}}
        ADV_DEC{{"Any ADVISORY Rule<br/>Triggered?"}}
        SUMMARY["advisor.py: RuleBasedSummaryAdvisor<br/>Builds grounded Executive Summary<br/>from verified deterministic outputs"]
    end

    %% 4. FINAL RESULTS & CI/CD OUTCOMES
    subgraph RESULTS["4. DecisionOutcome & Pipeline Results"]
        RES_BLOCK["VERDICT: BLOCKED<br/>- deterministic_block: true<br/>- Exit Code: 0 (advisory) / 1 (--enforce)"]
        RES_REVIEW["VERDICT: REVIEW_REQUIRED<br/>- deterministic_block: false<br/>- advisory_flags: [...]<br/>- Exit Code: 0"]
        RES_APPROVE["VERDICT: APPROVED<br/>- deterministic_block: false<br/>- advisory_flags: []<br/>- Exit Code: 0"]
    end

    TRIG_REPO --> PYTEST
    TRIG_PR --> PYTEST
    TRIG_PR --> BUILDER

    GIT --> BUILDER
    OAS --> BUILDER
    ITSM --> BUILDER

    BUILDER --> ARTIFACT
    ARTIFACT --> CLI
    POL --> CLI

    CLI --> POLICY_EVAL
    CLI --> DRIFT_EVAL

    POLICY_EVAL --> GATE_DEC
    DRIFT_EVAL --> GATE_DEC

    GATE_DEC -- "Yes (1+ BLOCK)" --> RES_BLOCK
    GATE_DEC -- "No (0 BLOCK)" --> ADV_DEC

    ADV_DEC -- "Yes (1+ ADVISORY)" --> RES_REVIEW
    ADV_DEC -- "No (0 ADVISORY)" --> RES_APPROVE

    RES_BLOCK --> SUMMARY
    RES_REVIEW --> SUMMARY
    RES_APPROVE --> SUMMARY
```