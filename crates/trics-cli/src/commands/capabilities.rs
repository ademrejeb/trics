//! Agent-facing capability manifest. This is deliberately curated: only
//! read-only, evidence-producing commands are exposed. Mutating commands remain
//! human-driven so an agent cannot silently rewrite code, Docker or findings.

use serde_json::json;

use crate::output::print_json;

pub fn capabilities(cli: &crate::args::Cli) -> anyhow::Result<i32> {
    let manifest = json!({
        "schema_version": 1,
        "name": "trics",
        "version": trics_core::VERSION,
        "description": "Local engineering intelligence: Atlas code analysis, Lens Docker observability and Guard security scanning. Read-only analysis; it never executes project code or modifies Docker/source files.",
        "safety": {
            "read_only": true,
            "executes_project_code": false,
            "mutates_docker": false,
            "mutates_source": false,
            "network": "optional: OSV dependency checks; use --offline to avoid network",
            "requires": ["a local project checkout", "a local TRICS database (created by `trics init`)"],
            "notes": [
                "Findings and evidence are redacted by Guard where secrets are detected.",
                "Docker and OSV are optional; absence is reported explicitly, never as a clean result.",
                "Agent-facing tools below only query/summarize existing data and run read-only analysis."
            ]
        },
        "commands": [
            {
                "name": "status",
                "title": "Project intelligence status",
                "description": "Return indexed file/symbol/edge counts, open findings by severity, Docker snapshot counts and the latest analysis.",
                "argv": ["--format", "json", "status"],
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "read_only": true,
                "timeout_seconds": 30,
                "examples": []
            },
            {
                "name": "brief",
                "title": "Repository briefing for a task",
                "description": "Combine persisted Atlas search, graph impact, hotspots, architecture and open Guard findings into one evidence-bearing briefing for a task intent, trimmed to an approximate token budget. Read-only: never indexes, scans, executes project code or mutates files.",
                "argv": ["--format", "json", "brief", "{{task}}"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "task": {"type": "string", "description": "Task or change intent to brief on."},
                        "budget": {"type": "integer", "minimum": 200, "default": 1600, "description": "Approximate token budget."},
                        "files": {"type": "integer", "minimum": 0, "maximum": 50, "default": 8, "description": "Maximum relevant files."}
                    },
                    "required": ["task"],
                    "additionalProperties": false
                },
                "read_only": true,
                "timeout_seconds": 30,
                "examples": [{"task": "agent context integration", "budget": 1600, "files": 8}]
            },
            {
                "name": "atlas.search",
                "title": "Search symbols, files and graph relationships",
                "description": "Search the Atlas index. Supports plain terms plus questions such as 'who calls name' and 'modules depending on path'.",
                "argv": ["--format", "json", "atlas", "search", "{{query}}"],
                "input_schema": {
                    "type": "object",
                    "properties": {"query": {"type": "string", "description": "Search terms or a graph question."}},
                    "required": ["query"],
                    "additionalProperties": false
                },
                "read_only": true,
                "timeout_seconds": 30,
                "examples": [{"query": "who calls processPayment?"}]
            },
            {
                "name": "atlas.cycles",
                "title": "Detect dependency cycles",
                "description": "List file-level circular dependencies with severity, members and explanation.",
                "argv": ["--format", "json", "atlas", "cycles"],
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "read_only": true,
                "timeout_seconds": 60,
                "examples": []
            },
            {
                "name": "atlas.hotspots",
                "title": "Find high-impact components",
                "description": "List components ranked by direct/transitive dependents with the explanation behind each score.",
                "argv": ["--format", "json", "atlas", "hotspots"],
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "read_only": true,
                "timeout_seconds": 120,
                "examples": []
            },
            {
                "name": "atlas.impact",
                "title": "Analyze change impact",
                "description": "Report changed files, direct/transitive dependents, affected tests/services and evidence paths. With no file argument it uses Git changes.",
                "argv": ["--format", "json", "atlas", "impact", "--file", "{{file}}"],
                "input_schema": {
                    "type": "object",
                    "properties": {"file": {"type": "string", "description": "Project-relative file path."}},
                    "required": ["file"],
                    "additionalProperties": false
                },
                "read_only": true,
                "timeout_seconds": 60,
                "examples": [{"file": "backend/src/auth/service.ts"}]
            },
            {
                "name": "atlas.architecture",
                "title": "Check architecture boundaries",
                "description": "Report configured architecture rule violations with source, target and severity.",
                "argv": ["--format", "json", "atlas", "architecture"],
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "read_only": true,
                "timeout_seconds": 60,
                "examples": []
            },
            {
                "name": "atlas.dead-code",
                "title": "List dead-code candidates",
                "description": "List unreferenced symbol/file candidates. These are heuristics, not proof; dynamic dispatch/reflection may still use them.",
                "argv": ["--format", "json", "atlas", "dead-code"],
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "read_only": true,
                "timeout_seconds": 120,
                "examples": []
            },
            {
                "name": "guard.findings",
                "title": "Read persisted security findings",
                "description": "Return the project's persisted findings and current analysis metadata. Does not run a scan.",
                "argv": ["--format", "json", "editor"],
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "read_only": true,
                "timeout_seconds": 30,
                "examples": []
            },
            {
                "name": "lens.containers",
                "title": "Read Docker container state",
                "description": "Return real container state and metrics from Docker. Fails explicitly when Docker is unavailable; never mutates containers.",
                "argv": ["--format", "json", "lens", "stats"],
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "read_only": true,
                "requires": ["Docker daemon"],
                "timeout_seconds": 60,
                "examples": []
            }
        ]
    });
    let _ = cli;
    print_json(&manifest)?;
    Ok(0)
}
