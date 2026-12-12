# TRICS for VS Code

This extension is a thin client over the local `trics` executable. Parsing,
Docker inspection and security rules stay in Rust; the extension only invokes
the stable `trics editor` JSON protocol and maps findings to VS Code
diagnostics.

## Requirements

- TRICS installed and available as `trics`, or set `trics.binaryPath`.
- A workspace initialized with `trics init` (project config is optional).

## Commands

- **TRICS: Analyze Project** — runs a change-focused unified analysis.
- **TRICS: Refresh Security Diagnostics** — loads persisted findings without re-running analysis.
- **TRICS: Show Change Impact for Current File** — calls `trics atlas impact`.
- **TRICS: Open Terminal Dashboard** — opens `trics tui` in a terminal.
- **TRICS: Run Doctor** — surfaces installation/Docker/OSV diagnostics.

## Settings

| setting | meaning |
|---|---|
| `trics.binaryPath` | executable path/name |
| `trics.analyzeOnSave` | refresh diagnostics after save (default false) |
| `trics.extraArgs` | extra global flags such as `--offline` |

## Install locally

```bash
cd extensions/vscode
npx @vscode/vsce package
code --install-extension trics-vscode-0.1.0.vsix
```

No build step is required: the extension is plain CommonJS and can be checked
with `npm run check`.

## Security

- Uses `execFile` with an argument array; no shell interpolation.
- Analysis never executes project code.
- No telemetry, account or cloud AI.
