# Installation and platform integration

TRICS is a single Rust binary. The core only needs the binary; Docker is optional
for Lens and network access is optional for OSV dependency checks.

## Requirements matrix

| platform | source build | prebuilt release | extra runtime |
|---|---|---|---|
| Windows x64 | Rust stable + MSVC Build Tools | `trics-windows-x64.zip` | Docker Desktop optional |
| Linux x64 / arm64 | Rust + C toolchain + curl | `.tar.gz` | Docker Engine optional |
| macOS Intel / Apple Silicon | Xcode CLT + Rust | `.tar.gz` | Docker Desktop optional |
| NixOS / nix | flake | — | `nixpkgs` |
| Container | Docker | image | project volume; socket optional |

Git is optional (change impact/hooks). Docker is optional (Lens). No Python,
Node, database server, daemon or account is required: SQLite is bundled.

## Windows (PowerShell 5.1+)

```powershell
# Install Rust/MSVC guidance, build and install into %LOCALAPPDATA%\TRICS\bin
.\scripts\install.ps1 -InstallDependencies

# Same, but add the install directory to the *user* PATH
.\scripts\install.ps1 -InstallDependencies -AddToPath

# Prebuilt release instead of a local build
.\scripts\install.ps1 -FromRelease -Version 0.1.1 -AddToPath

# Check dependencies only; no changes
.\scripts\install-deps.ps1 -DryRun
```

`-InstallBuildTools` asks winget to install Visual Studio 2022 Build Tools with
the C++ workload. It is a large download and only needed for source builds.
`-WithDocker` is available on `install-deps.ps1` and installs Docker Desktop via
winget. Installer scripts never edit shell profiles.

Verify:

```powershell
trics --version
trics doctor
```

## Linux

```bash
# Debian/Ubuntu, Fedora, Arch, openSUSE or Alpine: detect and install requirements
./scripts/install-deps.sh --with-git

# Build from this checkout and install to ~/.local/bin
./scripts/install.sh

# Or let the installer bootstrap missing dependencies (non-interactive)
./scripts/install.sh --install-deps --with-docker

# Prebuilt release
./scripts/install.sh --from-release --version 0.1.1
```

For a system-wide install:

```bash
sudo TRICS_INSTALL_DIR=/usr/local/bin ./scripts/install.sh --from-release --version 0.1.1
```

The dependency script supports `apt-get`, `dnf`, `yum`, `pacman`, `zypper` and
`apk`. Docker is opt-in because it installs a daemon and changes group
membership. Log out/back in after the docker group change.

## macOS

```bash
xcode-select --install           # once, if CLT are absent
./scripts/install-deps.sh --with-git
./scripts/install.sh
# or
./scripts/install.sh --install-deps
```

Apple Silicon and Intel release assets are separate. Homebrew itself is not
required; if you prefer it, install from source with
`cargo install --path crates/trics-cli`.

## Cargo

```bash
cargo install --path crates/trics-cli --locked
# or from a release checkout
cargo install --git https://github.com/ademrejeb/trics --package trics-cli --locked
```

Cargo installs into `~/.cargo/bin` (Windows: `%USERPROFILE%\.cargo\bin`). Ensure
that directory is on `PATH`.

## Prebuilt releases and checksums

Release assets are archives with a `SHA256SUMS` file:

- `trics-linux-x64.tar.gz`
- `trics-linux-arm64.tar.gz`
- `trics-macos-x64.tar.gz`
- `trics-macos-arm64.tar.gz`
- `trics-windows-x64.zip`

The installers verify `SHA256SUMS` when checksum tools are available. Release
binaries are produced by `.github/workflows/release.yml` when a `v*` tag is
pushed; this repository does not claim a release exists until the workflow runs.

## Docker

```bash
docker build -t trics:local .
docker run --rm -v "$PWD:/workspace:ro" -v trics-data:/home/trics/.local/share trics:local status
```

Use `docker-compose.example.yml` for a persistent mount. For Lens runtime
inspection, mount the Docker socket read-only and set `DOCKER_HOST`:

```bash
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -e DOCKER_HOST=unix:///var/run/docker.sock \
  -v "$PWD:/workspace:ro" trics:local lens ps --stats
```

Mounting the Docker socket grants host-level control. Prefer a restricted proxy
or run Lens on the host. Docker image runs as UID 10001 and sends no telemetry.

## Nix

From the repository root:

```bash
nix build .#default
./result/bin/trics --version
nix develop
```

The flake is Linux/macOS only. It builds the CLI from `Cargo.lock` and does not
require network at runtime.

## PATH, completions and updates

The installers print PATH instructions; only `-AddToPath` on Windows mutates the
user PATH. Generate shell completions without editing profiles:

```bash
trics completions bash > ~/.local/share/bash-completion/completions/trics
trics completions zsh  > ~/.zfunc/_trics
trics completions fish > ~/.config/fish/completions/trics.fish
trics completions powershell | Out-String | Invoke-Expression
```

Update by rerunning the installer or `cargo install --path crates/trics-cli
--locked --force`. The SQLite schema migrates automatically; back up with
`trics doctor` and copy the database when needed.

## Uninstall

```bash
./scripts/uninstall.sh
# Windows
.\scripts\uninstall.ps1
```

Only the binary is removed. Project databases/configuration remain so a later
reinstall keeps your history. Delete the platform TRICS data/config/cache
directories (or `TRICS_HOME`) intentionally to erase data.

## Different system integrations

| system | integration |
|---|---|
| Bash/Zsh/Fish/PowerShell | generated completions; no profile edits |
| Windows/WSL/Git Bash | Windows build for native; Linux build for WSL |
| Docker / Docker Desktop | image + project volume; socket only for Lens |
| CI | `--format json/sarif`, `--offline`, explicit `--fail-on` |
| VS Code | `extensions/vscode` thin client over `trics editor` |
| AI Agent Factory | read-only `trics capabilities` pack imported as CLI tools |
| Editors | stable `trics editor` JSON protocol version 1 |
| Nix | flake package/dev shell |
| Air-gapped | prebuilt archive; `--offline`; no account/daemon |

See [integration-guide.md](integration-guide.md) for end-to-end examples.
