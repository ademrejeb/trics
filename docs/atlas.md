# Atlas — codebase intelligence

Atlas parses real syntax with tree-sitter and stores symbols, files and graph
edges in SQLite. Resolution is explicitly classified; do not read an edge as
semantic proof when its confidence is low.

## Supported languages

| Language | Parser | Symbols/imports/calls |
|---|---|---|
| Rust | tree-sitter-rust | functions, methods, structs/enums/traits, use, calls, impls |
| TypeScript / TSX | tree-sitter-typescript | functions, classes/interfaces, imports, calls |
| JavaScript | tree-sitter-javascript | functions, classes, imports/requires, calls |
| Python | tree-sitter-python | functions/classes, imports/from, calls |
| Java | tree-sitter-java | methods/classes/interfaces, imports, calls |
| Go | tree-sitter-go | funcs/types, imports, calls |
| C / C++ | tree-sitter-c/cpp | functions/structs/classes, includes, calls |
| C# | tree-sitter-c-sharp | methods/classes/interfaces, using, calls |
| PHP | tree-sitter-php | functions/classes, use/require, calls |
| HTML / CSS | tree-sitter-html/css | structure and references where available |

Files above `atlas.max_file_size_bytes` are skipped. Discovery honors
`.gitignore`, hidden files policy and `atlas.exclude` globs. Symlinks are not
followed by default.

## Indexing

```bash
trics atlas index .
trics atlas index . --full
trics atlas rebuild .
trics atlas status
```

Incremental mode hashes file content and reuses stored analyses when unchanged.
Deleted files are removed. Indexing continues past parse errors; they surface in
reports. Persist duration/counts are shown in `status` and `analyze` output.

## Graph and confidence

Edges have a kind (`import`, `call`, `inherit`, `include`, `test`, `contains`)
and confidence:

- **resolved** — target file/symbol uniquely found in the index.
- **probable** — a plausible unique or conventional match; still heuristic.
- **unresolved** — no safe target; retained to show the call/import exists.

Cross-language and dynamic calls are not resolved semantically. Duplicate/global
names are not automatically linked.

```bash
trics atlas graph
trics atlas graph --file backend/src/auth/service.ts --depth 3
trics atlas graph --format mermaid
trics atlas graph --format dot
trics atlas graph --format json
```

## Cycles

```bash
trics atlas cycles
```

Strongly connected components over import/call/include/inherit edges. A cycle is
reported with members, path, severity and an explanation. Not every cycle is
critical; architecture context matters.

## Change impact

```bash
trics atlas impact                 # working tree changes
trics atlas impact --file src/auth/service.ts
```

For changed files Atlas reports direct dependents, transitive dependents,
affected tests (test edges plus obvious test files), boundaries crossed, paths,
and inferred links. A Compose service is listed as affected only when its name is
a path segment in the changed/affected set; the engine adds build-context evidence
separately.

## Hotspots

```bash
trics atlas hotspots
```

Hotspots combine in-degree, out-degree and transitive dependents, with a per-item
explanation. The score is a prioritisation heuristic, not a quality metric.

## Architecture rules

```toml
[[atlas.architecture.rules]]
name = "Domain isolation"
description = "Domain must not depend on infrastructure"
source = "backend/src/domain/**"
forbidden = ["backend/src/infrastructure/**"]
severity = "high"
```

```bash
trics atlas architecture
trics atlas architecture --check   # exit 1 when violations exist
```

Rules use file globs. Violations also become Atlas findings in unified analysis.
Rules can additionally be supplied in `rules/architecture/*.toml` (see
`load_architecture_rules`).

## Dead code

```bash
trics atlas dead-code
```

Candidates exclude tests, exported/public symbols and common entry points. The
reason string states the limitation: reflection, dynamic dispatch, framework
routing and cross-repository consumers can still use “unreferenced” symbols. This
is never an automatic deletion list.

## Search

```bash
trics atlas search "authentication service"
trics atlas search "who calls processPayment?"
trics atlas search "modules depending on user service"
```

Search is deterministic over names, paths, symbols and graph relationships. It
is not vector/semantic search and does not call an LLM.

## Briefing

```bash
trics brief "agent context integration"
trics brief "auth service refactor" --budget 1200 --files 6 --format json
```

`brief` is a read-only aggregation over the persisted index: it runs deterministic
search plus token/path matching, ranks relevant files (symbol hits, path tokens,
graph centrality), projects impact, highlights connected hotspots, includes
architecture violations and open Guard findings, and trims the result to an
approximate token budget (`ceil(serialized_chars / 4)`).

When Git reports changed files, impact is computed from those files. When it does
not, impact is seeded from the top relevant files and marked in both `warnings`
and `summary` as an intent-based projection, not a Git-discovered change set. An
empty index returns a valid `trics.brief/v1` envelope with `index.indexed=false`
and explains that `trics atlas index .` is required; `brief` never indexes on its
own.
