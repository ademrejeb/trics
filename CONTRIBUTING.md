# Contributing

TRICS is a Rust workspace. Keep engines independent, findings evidence-based and output machine-readable.

## Setup

```bash
git clone <repository>
cd trics
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features
cargo test --workspace
```

Rust 1.85+ is required. No Node build is needed for the VS Code extension; it is plain CommonJS.

## Rules

- Analysis must never execute repository code, write source files or modify Docker implicitly.
- Never claim a clean security result when OSV data was unavailable or stale.
- Every heuristic/inferred link must be labelled with confidence or evidence.
- Do not store full secrets. Add a redaction test for new secret patterns.
- Custom rules must be data, never executed code.
- Prefer a new engine rule over a special case in the CLI/TUI.
- Add tests for new rules and parsing formats in the owning crate; CLI behavior belongs in `crates/trics-cli/tests`.
- Do not create fixture files with real credentials. Use obvious fake values.
- Keep `cargo clippy ... -D warnings` clean in CI (the workflow enforces the same gates).

## Adding a Guard rule

1. Add the rule to the relevant module with a stable `GUARD-*` ID.
2. Set severity and confidence independently.
3. Extract redacted evidence and a concrete remediation.
4. Add a positive and a false-positive test.
5. Document it in `docs/guard.md`.

## Adding a language

1. Add the tree-sitter grammar to `Cargo.toml` and `languages.rs`.
2. Extend language detection and symbol/import/call kinds.
3. Add parser tests for symbols and imports.
4. Document the support level in `docs/atlas.md`.

## Release checklist

- Update `CHANGELOG.md` and workspace version.
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace`
- `cargo build --release --workspace`
- Run `cargo run --release -p trics-cli --example benchmark` and update `docs/performance.md`.
- Package the VS Code extension with `npx @vscode/vsce package`.
