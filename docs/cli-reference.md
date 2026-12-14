# CLI reference

All commands accept global flags before or after the subcommand:

```text
--format human|json|sarif|markdown|html|mermaid|dot
--json                 alias for --format json
--quiet                suppress non-essential human detail
--no-color             accepted; structured output is never ANSI-colored
--log-level <level>    error|warn|info|debug|trace (RUST_LOG also works)
```

Exit codes: `0` success, `1` policy block (Guard/analyze fail_on, architecture --check), `2` runtime/usage/config error.

## Setup and health

```bash
trics init [--hook]
trics doctor [--format json]
trics status
trics config show|path|validate|init
trics project list|info
```

- `init` creates the local project row, database and `.trics.toml` if absent; existing config is kept.
- `--hook` installs the managed pre-commit block (requires Git).
- `doctor` checks binary/config/database integrity/Git/Docker/OSV cache; critical config/DB failure exits 2.
- `status` shows counts, Docker snapshot counts, latest analysis/scans.
- `config init` refuses to overwrite an existing global config.

## Briefing

```bash
trics brief TASK [--budget TOKENS] [--files N] [--format json|human]
trics --format json brief "agent context integration"
```

- One read-only agent-facing call over the **persisted** index: no indexing, scanning, project execution or network.
- Returns the `trics.brief/v1` JSON envelope (arrays always present): project/index metadata, one evidence sentence, ranked relevant files with symbols and reasons, impact, hotspots, up to 8 open findings (high/critical first), up to 5 architecture violations, read-only follow-up queries and warnings.
- `--budget` defaults to 1600 approximate tokens (`ceil(serialized_chars / 4)`); trimming order is architecture, findings, hotspots, relevant files, symbols. `--files` defaults to 8.
- Impact comes from Git changed files when present; otherwise it is honestly marked as an intent-based projection seeded from the top relevant files.
- An empty index is not an error: the command exits `0` with `index.indexed=false`, a summary and warning explaining that `trics atlas index .` is required. An empty task exits `2`.
- `trics capabilities` exposes `brief` with argv `["--format", "json", "brief", "{{task}}"]`, `read_only: true`, plus `budget` and `files` options.

## Atlas

```bash
trics atlas index [PATH] [--full]
trics atlas rebuild [PATH]
trics atlas status
trics atlas graph [--file PATH] [--depth N]
trics atlas cycles
trics atlas impact [--file PATH ...]
trics atlas hotspots
trics atlas architecture [--check]
trics atlas dead-code
trics atlas search QUERY
```

- `graph` human output is a summary; use `--format mermaid|dot|json`.
- `impact` uses Git changed files when no `--file` is given.
- `architecture --check` exits 1 on violations.
- `search` supports “who calls X”, “callers of X”, “modules depending on X”.

## Lens

```bash
trics lens ps [--all] [--stats]
trics lens stats
trics lens watch [--interval SECONDS]
trics lens logs CONTAINER [--tail N] [--follow] [--output FILE]
trics lens images [--layers]
trics lens image inspect IMAGE
trics lens image layers IMAGE
trics lens image compare LEFT RIGHT
trics lens graph
trics lens security
```

- Requires a reachable Docker daemon except `graph`, which can emit Compose-only relationships.
- `--format json` is supported for listings; `graph --format mermaid` works.
- Logs are application data and are not redacted; `--output` writes them where asked.
- Container control is not exposed as a CLI command; analysis never mutates Docker.

## Guard

```bash
trics guard scan [PATH] [--staged] [--changed] [--history] [--offline] [--update-db] [--no-deps] [--fail-on LEVEL]
trics guard secrets [--staged] [--history]
trics guard deps [--offline] [--update-db]
trics guard diff
trics guard hook install|uninstall|status
trics guard rules
trics guard baseline [--output FILE]
```

- `--format sarif` emits SARIF 2.1.0.
- `--format json` includes scan metadata, findings, OSV status and per-category counts.
- `--fail-on` defaults to `guard.fail_on`.
- `guard deps` exits 1 when open vulnerabilities meet `fail_on`; availability is always in the output.
- `guard diff` is staged scanning.
- Hooks preserve existing content and document `TRICS_SKIP=1`.

## Unified analysis and reports

```bash
trics analyze [PATH] [--atlas] [--lens] [--guard] [--changed] [--full]
              [--offline] [--update-db] [--include-layers] [--no-images]
              [--no-deps] [--output FILE] [--fail-on LEVEL]
trics report [--run ID] [--output FILE] [--format ...]
trics watch [PATH] [--atlas] [--lens] [--guard] [--all] [--debounce MS]
trics editor [--analyze]
trics                       # TUI
trics tui
trics completions powershell|bash|zsh|fish
```

- Selecting any engine flag runs only selected engines; none means all.
- `--changed` limits Git-aware work (Atlas incremental, Guard changed files) but still produces a full report from persisted data.
- `--full` forces a full Atlas re-index and full scans.
- `--output` writes the rendered report; format is chosen by `--format` (human defaults to Markdown for a file).
- `report` reads the latest completed persisted analysis, or `--run`.
- `watch` is debounced, runs in-process, and exits cleanly on Ctrl+C.
- `editor` emits the versioned editor protocol; `--analyze` runs a change-focused analysis first.

`trics capabilities` emits a schema-versioned, read-only capability manifest for
agent tooling (see Factory `docs/CLI_CAPABILITIES.md`); it never exposes
mutating commands. The manifest includes `brief` for one-call task briefings
alongside the individual Atlas/Guard read-only tools.

JSON is intended for automation. Human output may add explanations and warnings;
the underlying structured data is stable within the protocol/version contract.
