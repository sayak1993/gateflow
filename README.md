# gateflow-itsm

Deterministic and LLM-assisted policy guardrail engine for enterprise ITSM and API change governance.

## Key Capabilities

1. **Deterministic Policy Evaluation (`src/gateflow/engine.py`):** Evaluates hard compliance rules (`BLOCK`) such as rollback plan requirements, freeze windows, and minimum approvals before any advisory step runs. Hard blocks cannot be overridden by advisory logic or an LLM.
2. **Cross-Artifact Drift Detection (`src/gateflow/drift.py`):** Flags contradictions between claimed change risk/intent and technical or API change signals (`has_breaking_change`, `removed_fields`, `auth_scope_changed`).
3. **Bounded Advisory Layer (`LLMAdvisor` / `src/gateflow/advisor.py`):** Produces review summaries for `ADVISORY` (`REVIEW_REQUIRED`) cases without bypassing deterministic blocks.

## PowerShell Setup & Usage
powershell
python -m venv .venv
..venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -v
gateflow --policy policies\default_itsm_policy.yaml --input samples\change.json
## Author & Attribution

- **Author:** Sayak De — Senior Business & Systems Analyst (`Randstad Digital LLC`), focused on AI governance, LLM guardrails, REST API/systems architecture, and workflow automation.
- **ORCID:** https://orcid.org/0009-0001-5390-4375
- **OpenReview:** `~Sayak_De1`
- **LinkedIn:** https://www.linkedin.com/in/sayak-de/

## License

MIT

# Flowchart
flowchart TD
    %% ==========================================
    %% 1. DATA SOURCES
    %% ==========================================
    subgraph SOURCES["1. Input Data Sources"]
        GIT["Git Diff (git diff --name-only / -U0)<br/>• Changed file paths -> affected_services<br/>• Removed schema fields / DROP COLUMN -> removed_fields<br/>• Auth/IAM/RBAC path edits -> auth_scope_changed"]
        OAS["OpenAPI Spec (openapi.yaml)<br/>• Mutating endpoints (POST/PUT/PATCH)<br/>• Missing mandatory headers (e.g., Idempotency-Key)"]
        ITSM["ITSM / PR / Kompass Metadata & Env Vars<br/>• change_id, title, environment, change_type<br/>• approvals_count, has_rollback_plan<br/>• claimed_low_risk, consumer_impact_assessed,<br/>  api_version_bumped, api_owner_approved"]
        POL["Governance Policy YAML<br/>(policies/default_itsm_policy.yaml)<br/>• Rollback, change freeze, destructive API,<br/>  and multi-service rules"]
    end

    %% ==========================================
    %% 2. TRIGGER & SCRIPT EXECUTION POINTS
    %% ==========================================
    subgraph EXEC["2. Trigger & Execution Points (GitHub Actions / Local CLI)"]
        TRIG_PR{{"Trigger A: App / API Pull Request<br/>or Candidate Release"}}
        TRIG_REPO{{"Trigger B: Push / PR to<br/>gateflow-itsm Repo"}}

        PYTEST["pytest -v<br/>(tests/test_engine.py)<br/>Verifies engine, drift, advisor,<br/>and builder script sanity"]

        BUILDER["Script Execution #1:<br/>python scripts/build_change_json.py<br/>--base &lt;base&gt; --head &lt;head&gt; --output change.json"]

        ARTIFACT[("Single Source of Truth:<br/>change.json<br/>(Validated ChangeRequest Payload)")]

        CLI["Script Execution #2:<br/>gateflow --policy policies/default_itsm_policy.yaml<br/>--input change.json"]
    end

    %% ==========================================
    %% 3. GOVERNANCE EVALUATION ENGINE
    %% ==========================================
    subgraph ENGINE["3. Core Evaluation Pipeline (src/gateflow/)"]
        POLICY_EVAL["engine.py: PolicyEngine<br/>Evaluates deterministic YAML rules<br/>(CHG-001 Rollback, CHG-002 Freeze,<br/>CHG-003 Destructive API, CHG-004 Multi-Service)"]
        DRIFT_EVAL["drift.py: detect_change_drift()<br/>• DRIFT-001: claimed_low_risk + breaking diff<br/>• DRIFT-002: removed_fields quorum &amp; attestations<br/>• DRIFT-003: auth_scope_changed quorum<br/>• DRIFT-004: mutating method + claimed_low_risk"]
        GATE_DEC{{"Any BLOCK Rule<br/>Triggered?"}}
        ADV_DEC{{"Any ADVISORY Rule<br/>Triggered?"}}
        ADVISOR["advisor.py: RuleBasedSummaryAdvisor<br/>(or Live LLM Adapter)<br/>Generates bounded plain-English<br/>blast-radius &amp; risk briefing"]
    end

    %% ==========================================
    %% 4. FINAL RESULTS & CI/CD OUTCOMES
    %% ==========================================
    subgraph RESULTS["4. DecisionOutcome JSON &amp; Pipeline Results"]
        RES_BLOCK["STATUS: BLOCKED<br/>• deterministic_block: true<br/>• llm_summary: null<br/>• CLI Exit Code: 1<br/>• Result: PR Merge / Prod Deploy Halted"]
        RES_REVIEW["STATUS: REVIEW_REQUIRED<br/>• deterministic_block: false<br/>• advisory_flags: [...]<br/>• llm_summary: Populated Review Brief<br/>• CLI Exit Code: 0<br/>• Result: Routed to Human Approver"]
        RES_APPROVE["STATUS: APPROVED<br/>• deterministic_block: false<br/>• advisory_flags: []<br/>• llm_summary: null<br/>• CLI Exit Code: 0<br/>• Result: Automated Pass to Next Stage"]
    end

    %% Flow connections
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

    ADV_DEC -- "Yes (1+ ADVISORY)" --> ADVISOR
    ADVISOR --> RES_REVIEW

    ADV_DEC -- "No (0 ADVISORY)" --> RES_APPROVE
