# Lens — Docker observability

Lens uses the Docker Engine API through Bollard. Docker is optional: when no
daemon is reachable, Lens reports the exact error and unified analysis continues
with Atlas/Guard.

## Connection

- Uses local Docker defaults (`docker_engine` named pipe on Windows,
  `/var/run/docker.sock` on Unix).
- Honors `DOCKER_HOST`.
- If `lens.docker_context` is set, TRICS asks `docker context inspect <name>`
  for the endpoint and connects to it; if the Docker CLI cannot resolve it, local
  defaults are used and the failure is visible in `doctor`/Lens status.
- `trics doctor` reports endpoint, server version, API version and actionable errors.
- Permissions: Docker socket/pipe access is powerful; TRICS does not raise privileges.

## Containers

```bash
trics lens ps
trics lens ps --all --stats
trics lens stats
trics lens watch --interval 3
```

Fields: ID, name, image, state/status, ports, Compose project/service labels,
restart count, uptime, user, mounts, added capabilities, privilege/host-network
flags, CPU %, memory used/limit/percent, network/block I/O, PIDs.

CPU calculation follows Docker's formula using deltas of container and system CPU
usage, multiplied by online CPUs. Memory subtracts `cache`/`inactive_file` where
the daemon reports it. Values are real daemon samples; on Windows/cgroups v2 some
fields can be absent, in which case they remain zero and no value is invented.

## Logs

```bash
trics lens logs api --tail 100
trics lens logs api --follow
trics lens logs api --follow --output api.log
```

`--follow` streams through the Docker API. Severity hints (`error`, `warn`, …)
are text heuristics and are labelled as such. Log files can contain sensitive
application data; TRICS does not redact application logs.

## Images

```bash
trics lens images --layers
trics lens image inspect api:1.2.3
trics lens image layers api:1.2.3
trics lens image compare api:old api:new
```

Reports ID, tags, size, user, entrypoint/command, base-image metadata when labels
provide it, plus layer IDs/sizes/created-by from image history. Comparison reports
size delta and added/removed layer IDs. TRICS does not claim which Dockerfile
instruction produced a layer unless build metadata records it.

## Compose relationships

```bash
trics lens graph
trics lens graph --format mermaid
```

Edges:
- `depends_on` from Compose;
- shared named networks;
- shared named volumes;
- Compose labels linking a running container to its service (`runtime`).

Name-based correlation elsewhere is explicitly labelled heuristic. Configured
relationships are marked as such; no runtime network-connection inference is
invented from ports alone.

## Runtime security

```bash
trics lens security
```

Lens findings (`LENS-DOCKER-*`):

| rule | signal |
|---|---|
| `PRIVILEGED` | `Privileged=true` |
| `HOST-NETWORK` | host network namespace |
| `SOCKET` | `/var/run/docker.sock` mounted |
| `ROOT-USER` | explicit root/0 user |
| `ROOT-USER-DEFAULT` | user unspecified (low confidence, image default may be root) |
| `CAPABILITY` | SYS_ADMIN/ALL/NET_ADMIN/SYS_PTRACE added |
| `NO-MEMORY-LIMIT` | memory limit 0 |
| `DB-PORT` | database port published beyond loopback |

Compose/Dockerfile equivalents are Guard rules; Lens intentionally focuses on
runtime inspect data. Analysis never stops/restarts/modifies containers.

## Anomalies

`lens.cpu_high_percent`, `memory_high_percent`, `restart_threshold` control baseline
signals. Sustained anomalies require three consecutive samples; a single spike is
not labelled sustained. Rapid memory growth requires >50% and >100 MiB. Unexpected
exits use the inspect exit code. Samples are retained up to `lens.retention_samples`.

## Limitations

- Daemon must be reachable; remote contexts depend on `docker context`/`DOCKER_HOST`.
- Windows containers expose different counters than Linux.
- Base image cannot always be identified.
- Log severity is heuristic, not structured severity.
- Compose files are parsed as configuration; dynamic `extends`/profiles are not fully evaluated.
