# TRICS

**Unified engineering intelligence for the terminal.**

TRICS answers three questions about a project, locally:

1. **What is inside my codebase?** — Atlas indexes real ASTs, builds a dependency graph, detects cycles, finds high-impact components and computes change impact.
2. **What is happening in my infrastructure?** — Lens talks to the Docker Engine API, reports real container metrics/logs/images and flags dangerous runtime configuration.
3. **What could compromise security or reliability?** — Guard scans secrets, code patterns, Dockerfiles, Compose, Kubernetes/Terraform and dependency lockfiles, and reports an explicit OSV availability status.

One orchestration layer correlates only evidence-backed facts — for example a modified file that is also a security finding and belongs to a Compose service build context.

Agents can discover a curated read-only tool surface with `trics capabilities`; the JSON manifest can be imported into AI Agent Factory as typed CLI tools plus a usage skill. For a fast task-oriented start, `trics brief "<task>" --format json` combines persisted Atlas search, impact, hotspots, architecture and open Guard findings into one budgeted JSON envelope.

> TRICS analyzes; it does not execute project code, mutate Docker, rewrite source files or call a cloud AI service. No account, telemetry or daemon is required.

## Status

Version `0.1.1` — a working, tested local tool. See [Known limitations](#known-limitations) for exactly what is heuristic or unavailable offline. It is not a substitute for a complete SAST/DAST programme.

## Quick start (under two minutes)

```bash
# 1. Build (Rust 1.85+)
cargo install --path crates/trics-cli

# 2. In your project
cd /path/to/project
trics init
trics analyze .

# 3. Explore the same results interactively
trics
```

Useful first commands:

```bash
trics brief "agent context integration" --format json   # one compact task briefing
trics guard secrets .            # fast secret scan
trics atlas hotspots             # components with the widest blast radius
trics atlas impact --file src/auth/service.ts
trics lens ps --stats            # real Docker CPU/memory (if Docker is running)
trics report --format markdown --output report.md
```

Everything is stored in a local SQLite database under the platform data directory. `TRICS_HOME=/some/dir` isolates every path (used by tests).

## Features

### Atlas — codebase intelligence
- Tree-sitter AST parsing for Rust, TypeScript/TSX, JavaScript, Python, Java, Go, C, C++, C#, PHP, HTML and CSS.
- Git-aware discovery, `.gitignore` and configured exclusions.
- Incremental indexing by content hash; `--full` re-parses everything.
- Symbols (functions/methods/classes/structs/…), imports, calls, inheritance and tests stored in SQLite.
- Dependency/call graph with **resolved / probable / unresolved** confidence — no invented edges from name equality alone.
- File-level cycles (strongly connected components), hotspots with explanations, architecture boundary rules, dead-code **candidates** with caveats.
- Change impact from the working tree, staged files, a commit or explicit paths; suggested affected tests when a test edge exists.
- Deterministic code search: names, paths, callers, dependents, modules.
- One-call repository briefing (`trics brief`) from persisted index state, trimmed to an explicit token budget with honest Git vs intent-projected impact.

### Lens — Docker observability
- Docker Engine API via Bollard, including `DOCKER_HOST` and configured contexts when the Docker CLI can resolve them.
- Container state, ports, restart count, uptime, user, mounts, capabilities, CPU, memory, network/block I/O, PIDs.
- Live `watch` and one-shot stats using Docker's own counters (CPU is computed from deltas; memory subtracts cache where available).
- Logs with a clearly labelled heuristic severity hint.
- Images, base-image labels (when present), layer sizes/history and two-image comparison.
- Compose service graph from `depends_on`, shared networks/volumes and runtime Compose labels — configured vs runtime is distinguished.
- Runtime security findings: privileged, host network, Docker socket, root user, dangerous capabilities, unset memory limits, externally published database ports.
- Baseline anomaly detection: sustained CPU/memory, rapid memory growth, restart loops, unexpected exits.
- No implicit stop/restart: container control methods exist but are only called explicitly outside analysis.

### Guard — security intelligence
- ~70 built-in rules across secrets, language patterns, Dockerfile, Compose, Kubernetes, Terraform, CI and dependencies.
- Severity and confidence are separate. Every finding has a fingerprint, evidence, remediation and stable rule ID.
- Secret evidence is redacted; private keys and tokens are never printed in full.
- Dependency inventory from Cargo, npm/yarn, Python requirements/Pipfile/Poetry, Go, Maven/Gradle, NuGet and Composer lockfiles.
- OSV `querybatch` with local cache, TTL, offline mode, explicit freshness and an honest **unverified** state when data is unavailable.
- SARIF 2.1.0 output for CI/code scanning.
- Custom rules (regex + file globs) validated at load; disabled explicitly if required.
- Managed pre-commit hook block with `TRICS_SKIP=1` escape; existing hook content is preserved.
- Baselines and suppressions; suppressions require a reason in the TUI and survive rescans.

### Unified engine
- `trics analyze .` runs Atlas → Lens → Guard, persists findings/containers/images/services/dependency inventory and an analysis record.
- Correlation examples:
  - a modified file that also has a security finding;
  - a high-impact changed component and its dependents;
  - a finding inside a Compose build context;
  - a Compose security finding tied to the services declared in that file;
  - a running container linked to its Compose service and runtime finding.
- Transparent risk index: weighted sum with component contributions, capped at 100 and labelled heuristic.
- Markdown, HTML, JSON and SARIF reports; terminal dashboard.
- Watch mode debounces filesystem events and re-runs selected engines without a daemon.

### Interfaces
- CLI with JSON/quiet/no-color modes, useful exit codes and shell completions.
- Ratatui TUI: Overview, Atlas, Lens, Guard, Analysis, Findings, Projects, History, Settings; search, filters, command palette, finding/container detail, suppression with reason, background analysis.
- Thin VS Code extension over a versioned JSON protocol (`trics editor`).

## Architecture

```text
                    trics-cli  ─────────────┐
                        │                   │
                    trics-tui               │
                        │                   │
                 ┌──────┴───────┐           │
                 │  trics-engine │◄──────────┘
                 └──┬────┬────┬──┘
          ┌─────────┘    │    └─────────┐
      trics-atlas   trics-lens   trics-guard
          └─────────┬────┴────┬─────────┘
                    │         │
                trics-core  trics-storage (SQLite)
                    │
             trics-integrations (Git, hooks, editor protocol)
```

Engines do not import each other. The engine composes them and persists through the `Store` trait. Docker and network availability never block local code analysis.

Full details: [docs/architecture.md](docs/architecture.md).

## Installation

Requirements: Rust stable **1.85+**, Git optional, Docker optional, network only for OSV lookups. Full platform setup, dependency bootstrap, prebuilt releases, Docker/Nix and uninstall instructions: [docs/installation.md](docs/installation.md). System integration recipes: [docs/integration-guide.md](docs/integration-guide.md).

```bash
cargo install --path crates/trics-cli
trics --version
```

Windows PowerShell:

```powershell
.\scripts\install.ps1 -InstallDependencies   # source build + dependency bootstrap
.\scripts\install.ps1 -FromRelease -Version 0.1.1 -AddToPath
```

Linux/macOS:

```bash
./scripts/install-deps.sh --with-git   # apt/dnf/pacman/zypper/apk or Xcode CLT
./scripts/install.sh                   # builds into ~/.local/bin
./scripts/install.sh --from-release --version 0.1.1
```

Docker/Nix/offline/agent integration is documented in the installation guide.

Prebuilt release packaging is generated by `.github/workflows/release.yml`; this repository does not claim an already-published binary. Shell completions:

```bash
trics completions powershell | Out-String | Invoke-Expression   # current session
trics completions bash > ~/.local/share/bash-completion/completions/trics
trics completions zsh  > ~/.zfunc/_trics
trics completions fish > ~/.config/fish/completions/trics.fish
```

## CLI examples

```bash
trics init
trics doctor
trics status

trics atlas index . --full
trics atlas graph --format mermaid
trics atlas cycles
trics atlas impact --file backend/src/auth/service.ts
trics atlas hotspots
trics atlas architecture --check
trics atlas dead-code
trics atlas search "who calls processPayment"

trics brief "agent context integration" --format json
trics brief "auth service refactor" --budget 1200 --files 6
trics --format json brief "agent context integration"

trics lens ps --stats
trics lens watch --interval 3
trics lens logs api --tail 100 --follow
trics lens images --layers
trics lens image compare api:old api:new
trics lens graph --format mermaid
trics lens security

trics guard scan . --offline
trics guard secrets .
trics guard deps --offline
trics guard diff
trics guard hook install
trics guard rules

trics analyze . --changed --no-images
trics analyze . --guard --offline --format json
trics report --format html --output report.html
trics watch . --atlas --guard
trics --format json status
```

Exit codes: `0` success, `1` policy-blocking findings or architecture violations under `--check`, `2` usage/runtime/configuration failure. See [docs/cli-reference.md](docs/cli-reference.md).

## TUI

Run `trics` (or `trics tui`). The dashboard reads persisted intelligence and starts real analysis in a background worker with `a`.

| key | action |
|---|---|
| `1`–`9` | Overview / Atlas / Lens / Guard / Analysis / Findings / Projects / History / Settings |
| `Tab` / `Shift+Tab` | cycle sections |
| `↑`/`↓`, `j`/`k` | move selection |
| `/` | search current lists |
| `Enter` | finding/container detail |
| `a` | run Atlas + Lens + Guard |
| `r` | reload persisted data |
| `f` / `g` | severity / engine filters |
| `x` | suppress selected finding with a required reason |
| `Ctrl+K` | command palette |
| `?` | help |
| `q` | quit |

The TUI never executes project code or changes Docker. Dataset details are in [docs/atlas.md](docs/atlas.md), [docs/lens.md](docs/lens.md), [docs/guard.md](docs/guard.md).

## Configuration

Global config: platform config dir (`trics/config.toml`), or `TRICS_CONFIG`.
Project config: `.trics.toml` at the project root, merged over global values.

```toml
[project]
name = "techverse"

[atlas]
enabled = true
exclude = ["target/**", "node_modules/**"]

[[atlas.architecture.rules]]
name = "Domain isolation"
source = "backend/src/domain/**"
forbidden = ["backend/src/infrastructure/**"]
severity = "high"

[lens]
enabled = true
metrics_interval_seconds = 3

[guard]
enabled = true
fail_on = "high"

[guard.osv]
enabled = true
offline = false
cache_ttl_hours = 24

[[guard.rules]]
id = "TEAM001"
name = "Internal token"
severity = "critical"
pattern = 'INTERNAL_TOKEN\s*=\s*["\x27][^"\x27]+'
file_patterns = ["**/*.py", "**/*.ts"]
message = "Potential hardcoded internal token."
remediation = "Load the token from the environment or a secret manager."
```

Custom rules are enabled by default when written. Configuration is validated; TRICS never overwrites an existing config. Full reference: [docs/configuration.md](docs/configuration.md).

## Security and privacy

- Local-first: SQLite + filesystem only. No telemetry, accounts or AI calls.
- Analysis never executes project code or shell commands from the repository.
- Secret evidence is redacted; the full secret is not logged or exported by Guard.
- Docker access is read-only during analysis; socket access grants host-level control and must be treated accordingly.
- Findings carry severity **and** confidence; absent OSV data is reported as unverified, never clean.
- Existing Git hooks are preserved; the TRICS block is marked and removable; `TRICS_SKIP=1` bypasses the hook intentionally.
- Repositories are untrusted input: paths are normalized, reads are confined to the project root for scans, and no rule file is executed as code.

Details: [docs/security.md](docs/security.md).

## Performance

Measured on Windows x86_64, release profile, with the reproducible benchmark example:

| workload | actual |
|---|---|
| CLI startup (median) | 19.6 ms |
| 1,200 files: full index | 232 ms |
| 1,200 files: search average | 11.5 ms |
| 10,000 files / 12,500 symbols: search average | 12.5 ms |
| 10,000 files: full index | 1.93 s |
| 10,000 files: Guard scan | 1.22 s |

These are measurements, not universal guarantees. Search met the <50 ms target at
10k files; graph hotspot traversal is the documented slow path at that scale.
See [docs/performance.md](docs/performance.md).

## VS Code extension

`extensions/vscode` is a plain CommonJS extension that invokes `trics editor`, maps diagnostics to the Problems panel and never duplicates engines.

```bash
cd extensions/vscode
npm run check
npx @vscode/vsce package
code --install-extension trics-vscode-0.1.0.vsix
```

Details: [docs/integrations.md](docs/integrations.md).

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features
cargo test --workspace
cargo build --release --workspace
cargo run --release -p trics-cli --example benchmark
```

Tests use temporary directories and `TRICS_HOME`; they never touch a real database, shell profile or Docker configuration. Docker-adjacent logic is covered by model, metrics and Compose unit tests; live daemon behavior is exercised only by explicit commands.

See [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md) and [docs/architecture.md](docs/architecture.md).

## Known limitations

- Import/call resolution is parser- and heuristic-based. Dynamic dispatch, reflection, framework routing and cross-repository calls can be missed; confidence is explicit.
- Dead code is a **candidate list**, not proof.
- Docker metrics, logs and runtime findings require a reachable daemon. Compose configuration analysis works without it.
- Image base-image identity is only reported when encoded in metadata; TRICS does not infer the exact Dockerfile instruction for a layer.
- OSV lookups require network access unless cached/offline data exists. An unavailable database is not a clean dependency scan.
- Compose relationships are configuration-derived unless labelled runtime. Name-based service correlation is labelled heuristic.
- The default installation has no semantic/LLM analysis; lexical, AST and fuzzy search are real, not vector search.
- Prebuilt binaries are produced by CI when a release is tagged; this repository does not pretend they are already published.
- The VS Code extension is install-from-source; it is not published to the marketplace by this repository.
- Watch mode is event-debounced and runs analysis in-process; it is not a persistent system daemon.

## Roadmap

- Optional local embedding provider behind a provider interface (clearly separate from lexical search).
- More language grammars and package ecosystems.
- Baselines UI/import-export and richer suppression workflows.
- Configurable policy packs and CI annotations.
- Signed release artifacts and marketplace packaging.
- Optional remote Docker contexts beyond CLI-resolved endpoints.

## License

MIT. See [LICENSE](LICENSE).
