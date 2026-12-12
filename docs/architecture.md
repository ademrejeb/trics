# Architecture

TRICS is a Cargo workspace with one responsibility per crate. The CLI and TUI are
presentation layers; they never parse code, inspect Docker or evaluate security
rules themselves.

```text
crates/
  trics-core          domain models, config, paths, Store trait, report schema
  trics-storage       SQLite store, migrations, repositories, backups
  trics-atlas         tree-sitter parsing, graph, queries, architecture rules
  trics-lens          Docker API client, Compose, metrics, logs, security
  trics-guard         secrets, code/Docker/IaC rules, dependencies, OSV, SARIF
  trics-engine        orchestration, correlation, risk, reports
  trics-integrations  Git plumbing, managed hooks, editor protocol
  trics-cli           clap commands, JSON/human output, exit codes
  trics-tui           ratatui dashboard over persisted data + background analysis
```

## Dependency direction

```text
trics-cli ──► trics-tui
    │             │
    └──► trics-engine ──► trics-atlas
                   ├──► trics-lens
                   ├──► trics-guard
                   └──► trics-integrations

all engines ──► trics-core ◄── trics-storage
```

- Engines are independently usable in tests and from the CLI.
- One engine failing is recorded in `Report.engine_errors` and does not abort the others.
- No engine imports another engine. `trics-engine` is the only composition point.
- Persistence is behind `trics_core::Store`; tests can use an in-memory SQLite store.

## Analysis pipeline

1. Discover project root (nearest `.trics.toml` or `.git`, otherwise current directory).
2. Load global config, deep-merge project `.trics.toml`, validate.
3. Insert an `analysis_runs` row with `running` status.
4. Atlas: index changed files, read graph/symbols/files from SQLite, compute cycles/hotspots/violations/dead-code/impact.
5. Lens: probe Docker, collect containers/stats/images, parse Compose, compute anomalies from persisted samples + current, derive runtime findings. Docker absence is a report limitation, not a crash.
6. Guard: scan files and lockfiles, query/read OSV data with explicit availability, apply baseline suppressions.
7. Persist metrics (pruned by `lens.retention_samples`), dependency packages and findings.
8. Reconcile fingerprints per engine; suppressed findings stay suppressed.
9. Correlate findings, changed files, graph impact and Compose services using concrete evidence.
10. Compute the transparent risk index and recommendations.
11. Store the full report JSON in `analysis_runs.summary`; CLI/TUI render from it.

## Storage

SQLite with WAL, foreign keys, bundled SQLite and versioned migrations
(`crates/trics-storage/src/migrations`). Main entities:

`projects`, `files`, `file_analyses`, `symbols`, `graph_edges`, `findings`,
`finding_suppressions`, `dependency_packages`, `scan_runs`, `analysis_runs`,
`containers`, `images`, `compose_services`, `metric_samples`, `settings`.

`finding_suppressions` is authoritative for suppression status; rescan upserts
preserve `status='suppressed'`. Dependency package inserts use the authoritative
project id, not a parser-populated default.

Backups use SQLite's online backup API (`Store::backup_to`). `trics doctor` runs
`PRAGMA integrity_check`.

## Configuration and paths

`Paths::resolve()` honors `TRICS_HOME` (all files in one directory), `TRICS_DB`,
`TRICS_CONFIG`, otherwise platform data/config/cache directories via `directories`.
No developer path is hardcoded.

## Output contracts

- `trics editor` emits `EditorAnalysis` (`protocol_version: 1`).
- `--format json` emits stable structured objects; human output is for terminals.
- SARIF 2.1.0 is available for Guard findings and whole analyses.
- Exit codes: `0` success, `1` policy/architecture block, `2` runtime/usage/config.

## Search performance

Code search filters candidate symbols/files in SQLite (`Store::search_symbols`,
`Store::search_files`) before ranking in memory. Graph questions load edges only
when the query requires them. See `docs/performance.md` for measured results.

## Failure behavior

- Docker unavailable: Lens summary says unavailable; Guard still scans Compose/Dockerfiles.
- OSV unavailable/offline without cache: status says unverified, limitations contain a warning.
- Parse errors: reported as file analysis issues; indexing continues.
- Network errors are never converted into a “clean” result.
- Git unavailable: change impact lists no changes; Atlas/Guard still scan the tree.

## Design constraints

- Repositories are untrusted input: no execution of repository code or rule files.
- Analysis performs read-only Docker calls. `LensClient::restart`/`stop` exist for
  explicit future actions and are not called by the pipeline.
- Correlation requires shared paths/build contexts/labels; name matching is marked heuristic.
- No semantic embedding or LLM is required. Lexical/AST search is advertised as such.
