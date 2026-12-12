# Performance

Targets are engineering goals, not fabricated results:

| operation | target |
|---|---|
| CLI startup | under 100 ms where practical |
| TUI startup | under 250 ms where practical |
| typical local search | under 50 ms for 10,000 entries |
| command retrieval | near instantaneous |
| analysis | incremental; no full re-parse when unchanged |

## Reproduce

```bash
cargo run --release -p trics-cli --example benchmark
BENCH_FILES_PER_LANGUAGE=2500 cargo run --release -p trics-cli --example benchmark
```

The example creates 4 source files per unit across Rust, TypeScript, Python and
Go plus a Dockerfile, indexes them into an in-memory SQLite database, measures an
incremental re-index, runs 100 searches, builds cycles/hotspots, and runs Guard
offline. It prints JSON including profile/OS/arch and timings. It does not touch
your database or network.

## Measured — Windows x86_64, release profile

Machine: Windows 10.0.26300, x86_64, Rust 1.97.1, SQLite bundled.

### 1,200 files / 1,500 symbols

| metric | result |
|---|---|
| full index | 232 ms |
| incremental re-index (unchanged files) | 188 ms |
| search average (100 queries) | 11.5 ms |
| cycles + hotspots | 95 ms |
| Guard scan (1,201 files, offline, no deps) | 175 ms |
| guard findings | 1 |
| database size | 1.66 MB |
| CLI startup median (15 runs) | 19.6 ms |
| CLI startup range | 17.2–25.4 ms |

### 10,000 files / 12,500 symbols

| metric | result |
|---|---|
| full index | 1,928 ms |
| incremental re-index (10,000 unchanged) | 1,545 ms |
| search average (100 queries) | 12.5 ms |
| cycles + hotspots | 7,253 ms |
| Guard scan (10,001 files, offline, no deps) | 1,224 ms |
| database size | 12.6 MB |

Search met the <50 ms target at 10k files. Cycles/hotspots are the slowest
analysis step on very large synthetic graphs because hotspots currently run a
bounded reverse traversal per node; this is a documented optimization target,
not a hidden cost.

## Notes

- Search currently loads project symbols/edges/files per call; it is deterministic
  and simple. At very large scale this is the first optimization target.
- Indexing is content-hash based; unchanged files are not re-parsed. At 1,200
  files, hashing/store overhead dominates the improvement over a full parse.
- Search now filters candidates in SQLite before ranking (this changed 10k-file
  search from 103 ms to 12.5 ms in the release benchmark).
- Docker statistics make one inspect/stats call per container and are not used
  unless Lens is selected.
- OSV requests are chunked and cached; offline mode avoids network entirely.
- The TUI performs no Docker/network calls on the UI thread; analysis runs in a
  worker with a separate SQLite connection.
- Numbers vary by machine, filesystem and antivirus. Never present these as
  universal guarantees.
