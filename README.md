# DAIL: Dependency-Aware Invariant Ledger

DAIL (Dependency-Aware Invariant Ledger) is a promotion gate for iterative, LLM-generated Terraform infrastructure changes. It records verified properties of the last accepted configuration as protected invariants, determines which invariants a candidate change may affect (via identity, dependency graph, and impact analysis), re-verifies affected and unprotected invariants, and promotes the candidate only when all required checks pass.

## Repository Structure

- `core/`: Deterministic safety and promotion engine:
  - `application/`: Orchestration, config loading, baseline, candidate tree, health checks, and recording.
  - `domain/`: Domain models, enums, hashing, invariants, patches, promotion, and state types.
  - `identity/`: Resource identity resolution and move detection.
  - `dependency/`: Dependency graph construction, indexing, and traversal.
  - `impact/`: Change impact analysis across the dependency graph.
  - `persistence/`: SQLite schema and repository implementation.
  - `promotion/`: Promotion decision, binding, policy, proofs, and commit logic.
  - `terraform_model/`: HCL lexer/parser, evaluation, normalization, and security rules.
  - `verification/`: Invariant verification engine and predicates.
- `evidence/`: Evidence service, correlation IDs, and structured logging.
- `llm/`: Provider-agnostic LLM adapters (Ollama, fake), prompt templates, schemas, and patch validation.
- `config/`: Base and environment-specific TOML configuration.
- `scripts/`: Local utility scripts (`dev.py`, `bootstrap.sh`, table generators).

## Quick Start

Requires Python 3.12 (standard library only for `core/` and `evidence/`):

```bash
pip install .                  # Install the dail package (optional extras: [llm], [verification], [aws], [dev])
python scripts/dev.py bootstrap   # Load dev config, initialize .local/ DB, run health checks
python scripts/dev.py health      # Run health checks
python scripts/dev.py lint        # Run black, ruff, and mypy (requires [dev] extras)
```
