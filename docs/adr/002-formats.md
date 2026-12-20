# ADR-002: Configuration, Rule, Baseline, and Report Formats

- **Status:** Accepted
- **Date:** 2026-12-20
- **Decision:** Use **TOML** for human-authored rules and settings, and **JSON** for machine-consumed baselines and scan reports (with SARIF 2.1.0 added in Phase 3).

## Rationale

- **TOML (`toml++`):**
  - Supports multi-line and literal strings (`'''...'''`), which dramatically reduces backslash-escaping errors when authoring regex rules.
  - Allows inline comments for documenting rule rationale, false-positive caveats, and settings.
  - Already familiar to users of Gitleaks and modern Rust/Python tooling.
- **JSON (`nlohmann/json`):**
  - Ubiquitous across CI pipelines, editors, and test scripts (including Python corpus scorers).
  - Strict, unambiguous schema for baselines (`version`, `generated_by`, `results[]` with SHA-256 fingerprints — never raw secrets) and scan reports (`schema_version`, `findings[]`).

## Consequences

- Phase 2 adds TOML config/rule loading with precedence: CLI flags > repo `sentinel.toml` > `$XDG_CONFIG_HOME/sentinel/config.toml` > embedded defaults.
- Phase 1 establishes JSON report output (`--format json`) and human-readable text output (`--format text`) with default secret redaction.
