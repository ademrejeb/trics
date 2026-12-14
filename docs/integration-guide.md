# Integration guide

TRICS is designed to be embedded in a developer workflow without running a
service. Every integration below uses the same local binary and database.

## Shells

Generate completions; the installer does not edit profiles.

```bash
# Bash
mkdir -p ~/.local/share/bash-completion/completions
trics completions bash > ~/.local/share/bash-completion/completions/trics
# Zsh
mkdir -p ~/.zfunc && trics completions zsh > ~/.zfunc/_trics
# Fish
trics completions fish > ~/.config/fish/completions/trics.fish
```

PowerShell:

```powershell
trics completions powershell | Out-String | Invoke-Expression
# Persist only if you want it in every session:
# Add the same line to $PROFILE (review it first).
```

WSL and Git Bash use the Linux binary; native PowerShell uses the Windows binary.
Paths are stored in the platform data/config directories or `TRICS_HOME`.

## VS Code

The extension is a thin client for `trics editor` (protocol v1) and never
reimplements Atlas/Lens/Guard.

```bash
cd extensions/vscode
npm run check
npx @vscode/vsce package
code --install-extension trics-vscode-0.1.0.vsix
```

Set `trics.binaryPath` when the CLI is not on PATH, and `trics.extraArgs` for
flags such as `--offline`. Diagnostics map critical/high to errors, medium to
warnings, low/info to information. `trics editor --analyze` runs a change-focused
analysis before returning diagnostics.

## AI Agent Factory / agent systems

TRICS exposes a curated read-only capability pack:

```bash
trics capabilities > trics.capabilities.json
```

The pack includes `brief` (`trics --format json brief "{{task}}"`), which
combines persisted Atlas search, impact, hotspots, architecture and open Guard
findings into one budgeted repository briefing; individual read-only Atlas/Guard
tools remain available for follow-up queries.

In Factory, open **Tools & MCP → Import a CLI capability pack**, paste the JSON,
then attach the generated tools to an agent node and the generated
`trics CLI capabilities` skill to `skill_ids`. The importer only accepts
`read_only: true` commands. Set `CLI_WORKSPACE_ROOT` and install `trics` inside
the API container/workspace.

The CLI executor uses argv only (no shell), an allowlist, cwd confinement,
timeout/output caps and rejects agent values starting with `-`. It cannot run
`trics index`, `guard scan`, or any mutating command because those are not in the
manifest. See `factory/docs/CLI_CAPABILITIES.md`.

## CI (GitHub Actions and generic)

```yaml
# .github/workflows/trics.yml
name: trics
on: [pull_request]
jobs:
  trics:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --path crates/trics-cli --locked
      - run: trics guard scan . --format sarif --offline > trics.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: trics.sarif }
      - run: trics analyze . --offline --no-images --fail-on high
```

Use `--offline` in CI unless you explicitly want OSV network data. A scan with
unavailable OSV data is reported as unverified, never clean. Do not run the TUI
in CI; use human/JSON/SARIF output.

## Docker / Compose

```bash
docker build -t trics:local .
docker run --rm -v "$PWD:/workspace:ro" trics:local status
```

Lens needs a Docker socket, which is a host-control boundary:

```bash
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -e DOCKER_HOST=unix:///var/run/docker.sock \
  -v "$PWD:/workspace:ro" trics:local lens ps --stats
```

Mount the project read-only. Persist `/home/trics/.local/share` for the index DB.
Docker Compose example is in `docker-compose.example.yml`.

## Nix

```bash
nix run .#default -- --version
nix develop
```

## Windows, WSL, Git Bash

- Native PowerShell: run `scripts/install.ps1 -InstallDependencies` (or
  `-FromRelease`), then `trics init` in a project.
- WSL: use the Linux installer inside the distribution; Docker Desktop can expose
  the daemon via `DOCKER_HOST` or the WSL integration settings.
- Git Bash: use `scripts/install.sh` only on a Linux-like environment; for native
  Windows use PowerShell. The binary path and project paths are normalized.

## Uninstall and data

`uninstall.sh` / `uninstall.ps1` remove only the binary. Project data remains so
reinstalling keeps history. To erase data, remove the TRICS data/config/cache
directories or `TRICS_HOME` deliberately.

## Troubleshooting

| symptom | action |
|---|---|
| `cargo: command not found` | `scripts/install-deps.sh`; open a new terminal or source `~/.cargo/env` |
| MSVC linker not found | Install VS Build Tools C++ workload; rerun `install-deps.ps1 -InstallBuildTools` |
| Docker unavailable | Lens is optional; Compose/Guard analysis still works |
| OSV unavailable | Use `--offline` knowingly; dependency risk is unverified |
| PowerShell execution policy | `powershell -ExecutionPolicy Bypass -File scripts\install.ps1` |
| `trics` not on PATH | Add install dir or rerun `-AddToPath` (Windows) / add `~/.local/bin` |
