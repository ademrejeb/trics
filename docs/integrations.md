# Integrations

## Editor protocol

`trics editor` prints a single JSON object (`protocol_version: 1`):

```json
{
  "protocol_version": 1,
  "project": "techverse",
  "root": "/home/me/techverse",
  "generated_at": "2026-12-11T12:00:00Z",
  "diagnostics": [
    {
      "fingerprint": "…",
      "file": "backend/src/auth/service.ts",
      "line": 12,
      "column": 1,
      "severity": "high",
      "engine": "guard",
      "rule_id": "GUARD-JS-EVAL",
      "message": "Dynamic code evaluation — const result = eval(input);",
      "evidence": "const result = eval(input);",
      "remediation": "Avoid eval; parse data explicitly or use a sandboxed library.",
      "suppressed": false
    }
  ],
  "changed_files": ["backend/src/auth/service.ts"],
  "summary": "4 open finding(s); …"
}
```

- `trics editor --analyze` runs a change-focused analysis first.
- Without `--analyze`, persisted findings are used.
- Findings without a file (or Git-history-only evidence with `git:` paths) are omitted from diagnostics.
- Consumed by `extensions/vscode`; other editors can use the same contract.

## VS Code extension

Location: `extensions/vscode` (plain CommonJS, no build step).

Commands:

- **TRICS: Analyze Project** → `trics analyze . --changed --no-images`, then refreshes diagnostics.
- **TRICS: Refresh Security Diagnostics** → `trics editor`.
- **TRICS: Show Change Impact for Current File** → `trics atlas impact --file <relative>`.
- **TRICS: Open Terminal Dashboard** → `trics tui` in a terminal.
- **TRICS: Run Doctor** → `trics doctor`.
- **TRICS: Show Findings Output** → opens the output channel.

Settings: `trics.binaryPath`, `trics.analyzeOnSave` (default false), `trics.extraArgs`.

```bash
cd extensions/vscode
npm run check
npx @vscode/vsce package
code --install-extension trics-vscode-0.1.0.vsix
```

Security: `child_process.execFile` with an argument array and `shell:false`; no
TypeScript analysis engines are duplicated. Diagnostics map critical/high to
errors, medium to warnings, low to information, info to hints.

## Git hooks

```bash
trics guard hook install
trics guard hook status
trics guard hook uninstall
```

The script runs a staged Guard scan and blocks at `guard.fail_on`. TRICS writes a
marked block and preserves existing content. `TRICS_SKIP=1` is the intentional
escape; it is documented in the hook block. Do not bypass it in CI.

## CI

Recommended pipeline:

```yaml
- run: cargo test --workspace
- run: cargo run --release -p trics-cli -- guard scan . --format sarif > trics.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: trics.sarif
```

`--offline` avoids network; OSV status remains in JSON/SARIF and must not be
interpreted as a clean result. Use `--fail-on high` explicitly in CI.

## Shell completions

```bash
trics completions powershell | Out-String | Invoke-Expression
trics completions bash > ~/.local/share/bash-completion/completions/trics
trics completions zsh > ~/.zfunc/_trics
trics completions fish > ~/.config/fish/completions/trics.fish
```

## Stable JSON contracts

- `trics editor`: protocol version 1, additive changes only within the version.
- `--format json`: report/finding/container/image structures serialize the core
  models. Fields are additive; consumers should ignore unknown fields.
- SARIF 2.1.0 for security tools.

## Shells and platforms

TRICS itself does not install shell hooks or profiles. Completions are generated;
no shell profile is modified. Paths use platform directories and `TRICS_HOME` for
portable isolation.
