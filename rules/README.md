# Defensive Rule Packs (`rules/`)

This directory stores declarative, defensive-only static analysis and secret-detection rule packs mapped directly to Turtle Ant - Defender's **10 Priority-Ranked Categories**:

- `rules/semgrep/` — Custom Semgrep YAML rules with `metadata.category_rank` (1–10) for AST-aware code inspection.
- `rules/gitleaks/` — Custom Gitleaks TOML rules and safe fixture allowlists so real secrets are detected and redacted without noisy false positives.

Phase 2 will wire these rule packs and built-in Go analyzers into the CLI orchestrator (`cli/internal/engine`).
