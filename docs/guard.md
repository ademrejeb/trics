# Guard — security intelligence

Guard is a local, deterministic scanner. It reports severity **and** confidence,
redacts evidence, and never modifies files.

## Secret detection

Patterns cover AWS access keys and secret keys, GitHub tokens/PATs, Slack, Stripe,
Google, OpenAI, npm, JWTs, bearer/authorization headers, password assignments,
connection strings, private-key blocks, and high-entropy assignments. Entropy
findings are labelled as heuristics.

- Evidence is redacted before storage/output. Full private key material is not printed.
- `.env`-like values and literal credentials are flagged; placeholders are avoided where practical.
- Automatic redaction is a safeguard, not a guarantee. Rotate exposed credentials.

```bash
trics guard secrets .
trics guard secrets . --staged
trics guard secrets . --history   # last commits, requires Git
```

## Language rules

| Rule group | Examples |
|---|---|
| Python | `GUARD-PY-EVAL`, `PY-EXEC`, `PY-PICKLE`, `PY-YAML`, `PY-SHELL`, `PY-OS-COMMAND`, `PY-SQL-CONCAT` |
| JavaScript/TypeScript | `JS-EVAL`, `JS-NEW-FUNCTION`, `JS-INNERHTML`, `JS-CHILD-PROCESS`, `JS-SQL` |
| Java | `JAVA-DESERIALIZE`, `JAVA-RUNTIME-EXEC` |
| Go | `GO-EXEC` |
| Rust | `RUST-UNSAFE` |
| C/C++ | `C-SHELL`, `C-UNSAFE-STRING`, `TLS-VERIFY`, `WEAK-HASH` |
| C# | `CS-DESERIALIZE` |
| PHP | `PHP-EVAL`, `PHP-UNSERIALIZE` |

Rules use AST-aware/text patterns where appropriate. Every finding includes a
false-positive caveat conceptually in its evidence/description; a match is not
proof of exploitability.

## Dockerfile

`GUARD-DOCKER-ROOT`, `DOCKER-UNPINNED-BASE`, `DOCKER-SECRET-ARG`,
`DOCKER-ADD-URL`, `DOCKER-CHMOD-777`, `DOCKER-PIPE-SHELL`, `DOCKER-HEALTHCHECK`.
Remediation text explains the safe alternative, not just the problem.

## Compose

`COMPOSE-PRIVILEGED`, `DOCKER-SOCKET`, `HOST-NETWORK`, `HOST-ROOT`,
`SENSITIVE-MOUNT`, `CAPABILITIES`, `DATABASE-PORT`, `PUBLIC-PORT`,
`UNPINNED-IMAGE`, `ROOT-USER`, `SECRET-ENV`, `RESOURCE-LIMITS`.

Compose is analyzed from configuration; Guard does not contact the daemon for
these findings. Runtime equivalents are Lens rules.

## Kubernetes, Terraform and CI

- K8s: `IAC-K8S-PRIVILEGED`, `HOST-NAMESPACE`, `HOSTPATH`, `ROOT`, `CAPABILITIES`,
  `INLINE-SECRET`, `PUBLIC-SERVICE`, `RESOURCE-LIMITS`.
- Terraform: `IAC-TF-PUBLIC-CIDR`, `PUBLIC-ACL`, `WILDCARD-ACTION`,
  `PLAINTEXT-SECRET`, `UNENCRYPTED`, `FORCE-DESTROY`.
- CI: `IAC-CI-PR-TARGET`, `IAC-CI-WRITE-PERMISSIONS`, `IAC-CI-UNPINNED-ACTION`.

YAML is parsed as data. Terraform/CI checks are targeted regex rules because
HCL is not parsed as an AST here. Rule file paths/line numbers are reported where
the parser provides them; YAML findings may point at line 1 with evidence naming
the service/path.

## Dependency inventory and OSV

Supported lockfiles/manifests:

- Rust: `Cargo.lock` (direct names from Cargo manifests where available)
- JavaScript: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`
- Python: pinned `requirements*.txt`, `Pipfile.lock`, `poetry.lock`
- Go: `go.sum` (direct names from `go.mod`)
- Java: `pom.xml`, `gradle.lockfile`
- .NET: `packages.lock.json`
- PHP: `composer.lock`

Unpinned requirements are skipped with a warning rather than assigned a fake
version. OSV `querybatch` queries are chunked and cached in
`<cache>/osv-cache.json` with `cache_ttl_hours`. Status explicitly distinguishes:

- `enabled/available` — checked or cached fresh;
- `offline` — only cache available; unchecked packages listed;
- unavailable — network/endpoint failure; findings may come from cache with warnings;
- disabled — dependency checks off.

**A scan with unavailable OSV data is not a clean dependency scan.**

```bash
trics guard deps .
trics guard deps --offline
trics guard deps --update-db
```

Severity mapping uses OSV database/ecosystem severity when present, otherwise a
documented Medium default. Finding confidence is High because the package version
match is exact; database freshness/availability is reported separately. Fixed
versions are extracted when OSV provides them.

## Custom rules

```toml
[[guard.rules]]
id = "TEAM001"
name = "Internal token"
severity = "critical"
confidence = "high"          # optional
pattern = 'INTERNAL_TOKEN\s*=\s*["\x27][^"\x27]+'
file_patterns = ["**/*.py", "**/*.ts"]
exclude = ["tests/**"]
message = "Potential hardcoded internal token."
remediation = "Use a secret manager."
enabled = true               # default true; set false to disable
```

Rules are validated (IDs, regex, globs) before use. They are data; no code from a
rule file is executed. `trics guard rules` lists configured rules.

## Baselines and suppressions

`guard.baseline` points at JSON in one of these shapes:

```json
["fingerprint-a", "fingerprint-b"]
{"fingerprints": ["fingerprint-a"]}
{"findings": [{"fingerprint": "fingerprint-a"}]}
```

Create a baseline from current open findings:

```bash
trics guard baseline --output .trics-baseline.json
```

Then reference it with `guard.baseline = ".trics-baseline.json"`. Relative paths
resolve from the project root. Baseline hits become `suppressed` with a reason.
TUI suppression requires a reason and is stored in `finding_suppressions`;
rescans preserve suppressed status. Use suppressions as accepted-risk records,
not silent deletion.

## Git integration

```bash
trics guard scan . --staged
trics guard scan . --changed
trics guard scan . --history
trics guard diff
trics guard hook install|status|uninstall
```

The pre-commit hook runs a staged scan and blocks at `guard.fail_on`. Existing
hook content is preserved in a marked block. `TRICS_SKIP=1` bypasses it
intentionally. Hook installation never overwrites a binary hook.

## SARIF

```bash
trics guard scan . --format sarif > trics.sarif
trics analyze . --format sarif > analysis.sarif
```

SARIF includes rule metadata, severity levels, locations, partial fingerprints and
suppressions.

## Rule inventory

Production IDs are defined in `crates/trics-guard/src`; `trics guard rules` lists
custom rules. Built-in production counts by area: secrets 15, language/code 23,
Docker/Compose 19, IaC (Kubernetes/Terraform/CI) 17 — 74 total. New rules
require positive and false-positive tests.
