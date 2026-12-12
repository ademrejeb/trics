# Configuration

Resolution order:

1. Built-in defaults.
2. Global config at the platform config path, or `TRICS_CONFIG`.
3. Project `.trics.toml`, deep-merged over global values.
4. CLI flags for the current invocation.

`TRICS_HOME` moves data/config/cache/database under one directory (tests and
portable installs). `TRICS_DB` overrides the database path.

## Project

```toml
[project]
name = "techverse"
description = "Engineering platform"
```

The name is used for the project row and reports. Existing config is never
overwritten by `trics init` or upgrades.

## General

```toml
[general]
default_format = "human"   # human|json|sarif|markdown|html|mermaid|dot
color = true
log_level = "warn"         # error|warn|info|debug|trace
```

## Atlas

```toml
[atlas]
enabled = true
exclude = ["target/**", "node_modules/**", "dist/**", "build/**"]
max_file_size_bytes = 2097152
follow_symlinks = false

[atlas.architecture]
enabled = false

[[atlas.architecture.rules]]
name = "Domain isolation"
description = "Domain must not depend on infrastructure"
source = "backend/src/domain/**"
forbidden = ["backend/src/infrastructure/**"]
severity = "high"
```

Rules are validated: non-empty name, source and forbidden globs must compile.

## Lens

```toml
[lens]
enabled = true
docker_context = "default"      # optional; falls back to DOCKER_HOST/local defaults
metrics_interval_seconds = 3    # 1..60
include_stopped = true
retention_samples = 500         # >=10
cpu_high_percent = 85.0         # 1..100
memory_high_percent = 85.0      # 1..100
restart_threshold = 3
```

Anomalies require sustained samples (three) for sustained CPU/memory. Retention is
enforced per project/container.

## Guard

```toml
[guard]
enabled = true
scan_secrets = true
scan_dependencies = true
scan_code = true
scan_docker = true
scan_iac = true
scan_history = false
exclude = []
baseline = "security-baseline.json"  # optional
fail_on = "high"                     # critical|high|medium|low|info

[guard.osv]
enabled = true
offline = false
cache_ttl_hours = 24
endpoint = "https://api.osv.dev/v1/querybatch"
timeout_seconds = 15
```

CLI `--offline`, `--update-db`, `--no-deps`, `--fail-on` override per invocation.
`fail_on` controls exit code 1 for blocking findings.

## Custom Guard rules

See [guard.md](guard.md#custom-rules). IDs, regex and globs are validated at load.
Missing `enabled` means enabled; set `enabled = false` explicitly to keep a rule
in config but inactive.

## Analysis

```toml
[analysis]
correlate_engines = true
scan_on_git_change = false
watch_debounce_ms = 750
changed_only_by_default = false
```

`watch` uses the debounce and re-runs selected engines. Correlation can be disabled
for lower noise.

## TUI

The TUI is read-only over configuration; edit the files. It shows effective values
in Settings. Theme/color options are intentionally not stored here: terminal
colors are used through ratatui/crossterm and degrade in non-color terminals.

## Environment

| variable | purpose |
|---|---|
| `TRICS_HOME` | all persistent paths under one directory |
| `TRICS_DB` | database file |
| `TRICS_CONFIG` | global config file |
| `DOCKER_HOST` | Docker endpoint |
| `RUST_LOG` | tracing filter (also `--log-level`) |
| `NO_COLOR` | accepted; structured output is not ANSI-colored |
| `TRICS_SKIP=1` | bypass managed Git hook (intentional) |

## Validation

`trics config validate` validates global and project files and exits 2 on failure.
`trics doctor` additionally checks database integrity, Git and Docker.
