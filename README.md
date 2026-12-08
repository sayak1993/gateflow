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
