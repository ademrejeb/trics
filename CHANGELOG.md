# Changelog

All notable changes are documented here. The format follows Keep a Changelog.

## [0.1.1] - 2026-12-12

### Fixed

- Release packaging builds both macOS architectures on current runners and publishes checksummed archives.
- Cross-platform installers and integration guides.

## [0.1.0] - 2026-12-11

### Added

- Atlas: tree-sitter indexing for 13 language modes, incremental content-hash indexing, symbols/edges, cycles, hotspots, architecture rules, dead-code candidates, change impact and deterministic search.
- Lens: Docker Engine API client, real container metrics, logs, images/layers/comparison, Compose service graph, runtime security checks and baseline anomaly detection.
- Guard: secret detection with redaction, language rules, Dockerfile/Compose/Kubernetes/Terraform/CI checks, dependency inventory, OSV querybatch with cache/offline/explicit availability, custom rules, baselines, SARIF and managed Git hooks.
- Engine: unified orchestration, persistence, evidence-backed cross-engine correlation, transparent risk index, actions and reports (Markdown/HTML/JSON/SARIF).
- CLI: init/doctor/status/config/project/atlas/lens/guard/analyze/report/watch/editor/completions, JSON and quiet modes, exit-code policy.
- TUI: persisted dashboards, live background analysis, filters, search, detail views, suppression with reason, project/history/settings screens, command palette.
- VS Code extension: thin `trics editor` protocol client with diagnostics and change-impact command.
- Agent capability manifest (`trics capabilities`) exposing curated read-only tools, plus Factory CLI capability-pack import.
- Cross-platform dependency installers, source/release installers, Docker image/compose, Nix flake, checksummed release archives, and platform integration docs.
- Tests, benchmark example, install scripts, CI/release workflows and documentation.

### Security

- Analysis never executes project code or mutates Docker/source files.
- Secrets are redacted; private key material is not printed.
- Docker access is read-only during analysis; control methods require explicit user commands.
