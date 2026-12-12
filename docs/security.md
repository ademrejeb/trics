# Security and privacy

TRICS is a security tool that treats repositories as untrusted input. It must not
become an execution surface.

## Threat model

| Asset | Threat | Mitigation |
|---|---|---|
| Source and configuration | malicious content when scanned | no compilation/execution; parsers/regex only; bound file size/time |
| Credentials in code/logs | accidental disclosure | redaction before storage/output; private-key suppression |
| Docker host | unintended mutation | read-only analysis calls; control methods only explicit |
| User Git hook/config | destructive integration | marked block, backup, preserve existing content, no overwrite |
| Local database | corruption/upgrade loss | WAL, foreign keys, migrations, integrity check, online backup |
| Network | data exfiltration/telemetry | only explicit OSV query; no account/AI/telemetry; offline mode |
| Custom rules | code execution | rules are regex/glob data, validated; never executed |
| Editor integration | command injection | `execFile` argv, no shell; documented JSON protocol |

## Execution safety

- Analysis never executes project code, package scripts, containers or shell strings.
- Git is invoked as argv (no shell) and only for reads/hook management.
- Docker is used read-only during analysis: version, list, inspect, stats, logs,
  images/history. No start/stop/restart/remove in the pipeline.
- No source file is rewritten. Reports are written only where you ask.
- Secret evidence and log output: Guard redacts secret findings. Application logs
  printed by `lens logs` are **not** redacted because they are user data; treat
  exported logs accordingly.

## Docker socket

Mounting `/var/run/docker.sock` into a container is effectively host root. Guard
flags it as critical. TRICS itself needs Docker access only for Lens; the daemon's
permissions govern what it can read. Do not run TRICS with elevated privileges it
does not need.

## Secret handling

- Findings store redacted evidence, not the complete credential.
- Private keys/JWTs/tokens are masked.
- Secret values are never intentionally logged by TRICS.
- Redaction is best-effort; false negatives are possible. Rotate anything exposed.
- Tests use obvious fake credentials and assert redaction.

## Network use

The only outbound feature is OSV vulnerability lookup (enabled by default). It is
disabled by `guard.osv.enabled=false`, `--offline`, or `guard.osv.offline=true`.
The cache path is local. There is no telemetry, remote account, hosted database or
AI provider. Docker/Unix sockets and Git are local interfaces.

## Findings integrity

- Fingerprints are stable hashes of engine/rule/location/scope/evidence.
- Suppressions and baselines are explicit, reasoned records.
- Severity and confidence are independent.
- Unavailable OSV data yields an **unverified** status, not “clean.”
- Correlation requires concrete shared evidence; name matching is labelled.

## Repository isolation

Scans walk the project root with Git-aware ignores and configured exclusions.
Absolute/`..` paths from changed-file lists are normalized and confined before
reads. No temporary file contains secrets by design; reports are plaintext unless
you protect them yourself.

## Responsible disclosure

Report security issues in TRICS privately to the maintainers. Do not include real
credentials in an issue; use redacted reproductions.
