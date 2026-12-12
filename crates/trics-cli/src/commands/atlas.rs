//! Atlas commands: indexing, graph exports, cycles, impact, hotspots,
//! architecture rules, dead code and deterministic search.

use std::collections::{HashSet, VecDeque};
use std::path::Path;

use trics_atlas::{CodeGraph, IndexOptions};
use trics_core::models::{now, GraphEdge};
use trics_core::report::ImpactSummary;

use crate::args::{AtlasCommand, Format};
use crate::context::Context;
use crate::output::{print_json, resolved_format};
use trics_core::Store as _;

pub fn run(cli: &crate::args::Cli, command: AtlasCommand) -> anyhow::Result<i32> {
    match command {
        AtlasCommand::Index { full, path } => {
            index(cli, Path::new(&path), full)?;
            Ok(0)
        }
        AtlasCommand::Rebuild { path } => {
            index(cli, Path::new(&path), true)?;
            Ok(0)
        }
        AtlasCommand::Status => status(cli).map(|_| 0),
        AtlasCommand::Graph { file, depth } => graph(cli, file.as_deref(), depth).map(|_| 0),
        AtlasCommand::Cycles => cycles(cli).map(|_| 0),
        AtlasCommand::Impact { files } => impact(cli, files).map(|_| 0),
        AtlasCommand::Hotspots => hotspots(cli).map(|_| 0),
        AtlasCommand::Architecture { check } => architecture(cli, check),
        AtlasCommand::DeadCode => dead_code(cli).map(|_| 0),
        AtlasCommand::Search { query } => search(cli, &query).map(|_| 0),
    }
}

fn index(cli: &crate::args::Cli, path: &Path, full: bool) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let mut context = Context::load(path, true)?;
    let options = IndexOptions {
        full,
        ..Default::default()
    };
    let report =
        trics_atlas::index_project(&context.project, &context.config, &context.store, &options)?;
    context.project.last_indexed_at = Some(now());
    context.project.updated_at = now();
    context.store.update_project(&context.project)?;
    if format == Format::Json {
        print_json(&serde_json::json!({
            "files": report.files,
            "parsed": report.parsed,
            "unchanged": report.unchanged,
            "deleted": report.deleted,
            "errors": report.errors,
            "symbols": report.symbols,
            "edges": report.edges,
            "duration_ms": report.duration_ms,
            "languages": report.languages,
        }))?;
    } else if !cli.quiet {
        println!("Atlas indexed {}", context.root.root.display());
        println!("  files:     {}", report.files);
        println!(
            "  parsed:    {} (unchanged {}, deleted {}, errors {})",
            report.parsed, report.unchanged, report.deleted, report.errors
        );
        println!("  symbols:   {}", report.symbols);
        println!("  edges:     {}", report.edges);
        println!("  duration:  {} ms", report.duration_ms);
        if !report.languages.is_empty() {
            println!(
                "  languages: {}",
                report
                    .languages
                    .iter()
                    .map(|(language, count)| format!("{language}={count}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(())
}

fn status(cli: &crate::args::Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let files = context.store.list_files(&context.project.id)?;
    let symbols = context.store.list_symbols(&context.project.id)?;
    let analyses = context.store.list_file_analyses(&context.project.id)?;
    let edges = context.store.list_edges(&context.project.id)?;
    let graph = CodeGraph::new(&context.project.id, &edges);
    let languages: std::collections::BTreeMap<String, usize> =
        files.iter().fold(Default::default(), |mut map, file| {
            *map.entry(file.language.as_str().to_string()).or_insert(0) += 1;
            map
        });
    if format == Format::Json {
        print_json(&serde_json::json!({
            "project": context.project,
            "files": files.len(),
            "symbols": symbols.len(),
            "edges": edges.len(),
            "parsed_files": analyses.len(),
            "languages": languages,
            "last_indexed_at": context.project.last_indexed_at,
        }))?;
    } else {
        println!(
            "Atlas: {} files, {} parsed, {} symbols, {} edges",
            files.len(),
            analyses.len(),
            symbols.len(),
            graph.edges.len()
        );
        if !languages.is_empty() {
            println!(
                "Languages: {}",
                languages
                    .iter()
                    .map(|(language, count)| format!("{language}={count}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        println!(
            "Last indexed: {}",
            context
                .project
                .last_indexed_at
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| "never".into())
        );
    }
    Ok(())
}

fn graph(cli: &crate::args::Cli, file: Option<&str>, depth: usize) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let edges = context.store.list_edges(&context.project.id)?;
    let selected = match file {
        Some(file) => subgraph(&edges, file, depth),
        None => edges.clone(),
    };
    match format {
        Format::Json => print_json(&selected)?,
        Format::Mermaid => {
            println!("flowchart LR");
            let mut nodes: HashSet<&str> = HashSet::new();
            for edge in &selected {
                for node in [edge.from_path.as_str(), edge.to_path.as_str()] {
                    if nodes.insert(node) {
                        println!("  n{}[\"{}\"]", safe_id(node), node);
                    }
                }
                println!(
                    "  n{} -->|{}| n{}",
                    safe_id(&edge.from_path),
                    edge.kind.as_str(),
                    safe_id(&edge.to_path)
                );
            }
        }
        Format::Dot => {
            println!("digraph trics {{");
            println!("  rankdir=LR;");
            let mut nodes: HashSet<&str> = HashSet::new();
            for edge in &selected {
                for node in [edge.from_path.as_str(), edge.to_path.as_str()] {
                    if nodes.insert(node) {
                        println!("  \"{}\";", node.replace('"', "\\\""));
                    }
                }
                println!(
                    "  \"{}\" -> \"{}\" [label=\"{}\"];",
                    edge.from_path.replace('"', "\\\""),
                    edge.to_path.replace('"', "\\\""),
                    edge.kind.as_str()
                );
            }
            println!("}}");
        }
        _ => {
            if let Some(file) = file {
                println!(
                    "Graph around {file} (depth {depth}) — {} edges",
                    selected.len()
                );
            } else {
                println!(
                    "{} graph edges. Use --format mermaid|dot|json for export.",
                    selected.len()
                );
            }
            for edge in selected.iter().take(500) {
                println!(
                    "  {} --{}--> {}",
                    edge.from_path,
                    edge.kind.as_str(),
                    edge.to_path
                );
            }
            if selected.len() > 500 {
                println!(
                    "... {} more edges; use a structured format for the full graph",
                    selected.len() - 500
                );
            }
        }
    }
    Ok(())
}

fn subgraph(edges: &[GraphEdge], start: &str, depth: usize) -> Vec<GraphEdge> {
    let mut nodes = HashSet::new();
    nodes.insert(start.to_string());
    let mut frontier = VecDeque::from([(start.to_string(), 0usize)]);
    while let Some((node, level)) = frontier.pop_front() {
        if level >= depth {
            continue;
        }
        for edge in edges {
            let next = if edge.from_path == node {
                Some(edge.to_path.clone())
            } else if edge.to_path == node {
                Some(edge.from_path.clone())
            } else {
                None
            };
            if let Some(next) = next {
                if nodes.insert(next.clone()) {
                    frontier.push_back((next, level + 1));
                }
            }
        }
    }
    edges
        .iter()
        .filter(|edge| nodes.contains(&edge.from_path) || nodes.contains(&edge.to_path))
        .cloned()
        .collect()
}

fn safe_id(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect()
}

fn cycles(cli: &crate::args::Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let graph = CodeGraph::from_store(&context.store, &context.project.id)?;
    let cycles = trics_atlas::detect_cycles(&graph);
    if format == Format::Json {
        print_json(&cycles)?;
    } else if cycles.is_empty() {
        println!("No file-level dependency cycles detected.");
    } else {
        for cycle in &cycles {
            println!(
                "{:?} cycle ({} files): {}",
                cycle.severity,
                cycle.files.len(),
                cycle.files.join(" -> ")
            );
            println!("  {}", cycle.explanation);
        }
    }
    Ok(())
}

fn impact(cli: &crate::args::Cli, files: Vec<String>) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let graph = CodeGraph::from_store(&context.store, &context.project.id)?;
    let changed = if files.is_empty() {
        context.git_changed()
    } else {
        files
    };
    if changed.is_empty() {
        println!("No changed files detected. Pass --file <path> or modify tracked files.");
        return Ok(());
    }
    let services: Vec<String> = context
        .store
        .list_compose_services(&context.project.id)
        .map(|services| services.into_iter().map(|service| service.name).collect())
        .unwrap_or_default();
    let summary: ImpactSummary = trics_atlas::impact(&graph, &changed, &services);
    if format == Format::Json {
        print_json(&summary)?;
    } else {
        println!("Impact of {} changed file(s):", changed.len());
        for file in &changed {
            println!("  changed: {file}");
        }
        println!(
            "  direct dependents:      {}",
            summary.direct_dependents.len()
        );
        println!(
            "  transitive dependents:  {}",
            summary.transitive_dependents.len()
        );
        println!("  affected tests:         {}", summary.affected_tests.len());
        println!(
            "  affected services:      {}",
            summary.affected_services.join(", ")
        );
        if !summary.inferred.is_empty() {
            println!("  inferred (lower confidence): {}", summary.inferred.len());
        }
        if !summary.affected_tests.is_empty() {
            println!("\nSuggested tests:");
            for test in &summary.affected_tests {
                println!("  {test}");
            }
        }
        if !summary.transitive_dependents.is_empty() {
            println!("\nAffected files:");
            for file in summary.transitive_dependents.iter().take(100) {
                println!("  {file}");
            }
        }
    }
    Ok(())
}

fn hotspots(cli: &crate::args::Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let graph = CodeGraph::from_store(&context.store, &context.project.id)?;
    let hotspots = trics_atlas::hotspots(&graph);
    if format == Format::Json {
        print_json(&hotspots)?;
    } else {
        println!(
            "{:<50} {:>7} {:>5} {:>6}  explanation",
            "component", "score", "in", "trans"
        );
        for hotspot in hotspots {
            println!(
                "{:<50} {:>7.1} {:>5} {:>6}  {}",
                truncate(&hotspot.path, 50),
                hotspot.score,
                hotspot.in_degree,
                hotspot.transitive_dependents,
                hotspot.explanation
            );
        }
    }
    Ok(())
}

fn architecture(cli: &crate::args::Cli, check: bool) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let graph = CodeGraph::from_store(&context.store, &context.project.id)?;
    let rules = trics_atlas::load_architecture_rules(&context.root.root, &context.config);
    let violations = trics_atlas::architecture_violations(&graph, &rules);
    if format == Format::Json {
        print_json(&serde_json::json!({
            "rules": rules,
            "violations": violations,
        }))?;
    } else if violations.is_empty() {
        println!("Architecture check passed ({} rules).", rules.len());
    } else {
        for violation in &violations {
            println!(
                "{:?} {}: {} -> {}",
                violation.severity, violation.rule, violation.source_file, violation.target_file
            );
            println!("  {}", violation.description);
        }
    }
    Ok(if check && !violations.is_empty() {
        1
    } else {
        0
    })
}

fn dead_code(cli: &crate::args::Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let graph = CodeGraph::from_store(&context.store, &context.project.id)?;
    let symbols = context.store.list_symbols(&context.project.id)?;
    let files = context.store.list_files(&context.project.id)?;
    let candidates = trics_atlas::dead_code(&symbols, &graph, &files);
    if format == Format::Json {
        print_json(&candidates)?;
    } else if candidates.is_empty() {
        println!("No dead-code candidates found (this is not proof that all code is reachable).");
    } else {
        for candidate in candidates.iter().take(300) {
            println!(
                "{:?} {} {} — {}",
                candidate.confidence, candidate.kind, candidate.symbol, candidate.reason
            );
            println!("  {}", candidate.file);
        }
    }
    Ok(())
}

fn search(cli: &crate::args::Cli, query: &str) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    if context.store.list_symbols(&context.project.id)?.is_empty() {
        anyhow::bail!("Atlas index is empty; run `trics atlas index .` first");
    }
    let hits = trics_atlas::search(&context.store, &context.project.id, query)?;
    if format == Format::Json {
        print_json(&hits)?;
    } else if hits.is_empty() {
        println!("No matches for \"{query}\".");
    } else {
        for hit in hits {
            println!(
                "{:<10} {:<40} {}:{}",
                hit.kind,
                truncate(&hit.name, 40),
                hit.path,
                hit.line
            );
            if !hit.detail.is_empty() {
                println!("           {}", hit.detail);
            }
        }
    }
    Ok(())
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        value
            .chars()
            .take(max.saturating_sub(1))
            .collect::<String>()
            + "…"
    }
}
