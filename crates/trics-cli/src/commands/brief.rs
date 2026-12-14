//! `trics brief` — one read-only agent-facing repository briefing.
//!
//! This module only loads persisted state and handles output. Ranking and
//! budget trimming live in `crate::brief` so they stay deterministic and easy
//! to test.

use trics_core::models::FindingStatus;
use trics_core::store::FindingFilter;
use trics_core::Store as _;

use crate::args::{BriefArgs, Format};
use crate::brief::{build_brief, Brief, BriefInput};
use crate::context::Context;
use crate::output::{print_json, resolved_format};

pub fn brief(cli: &crate::args::Cli, args: BriefArgs) -> anyhow::Result<i32> {
    let task = args.task.trim().to_string();
    if task.is_empty() {
        anyhow::bail!("brief requires a non-empty task or change intent");
    }

    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let files = context.store.list_files(&context.project.id)?;
    let symbols = context.store.list_symbols(&context.project.id)?;
    let edges = context.store.list_edges(&context.project.id)?;
    let findings = context.store.list_findings(
        &context.project.id,
        &FindingFilter {
            status: Some(FindingStatus::Open),
            ..Default::default()
        },
    )?;
    let services: Vec<String> = context
        .store
        .list_compose_services(&context.project.id)
        .map(|services| services.into_iter().map(|service| service.name).collect())
        .unwrap_or_default();
    let search_hits = if files.is_empty() {
        Vec::new()
    } else {
        trics_atlas::search(&context.store, &context.project.id, &task)?
    };
    let architecture_rules =
        trics_atlas::load_architecture_rules(&context.root.root, &context.config);

    let brief = build_brief(BriefInput {
        project_id: context.project.id.clone(),
        task,
        project_name: context.project.name.clone(),
        project_root: context.project.root.clone(),
        last_indexed_at: context
            .project
            .last_indexed_at
            .map(|value| value.to_rfc3339()),
        budget: args.budget,
        max_files: args.files,
        file_paths: files.into_iter().map(|file| file.path).collect(),
        symbols,
        edges,
        search_hits,
        changed_files: context.git_changed(),
        services,
        findings,
        architecture_rules,
    });

    if format == Format::Json {
        print_json(&brief)?;
    } else {
        print_human(&brief, cli.quiet);
    }
    Ok(0)
}

fn print_human(brief: &Brief, quiet: bool) {
    println!("Brief: {}", brief.task);
    println!("Project: {} ({})", brief.project.name, brief.project.root);
    println!(
        "Index: {} files, {} symbols, {} edges (last indexed: {})",
        brief.index.files,
        brief.index.symbols,
        brief.index.edges,
        brief.index.last_indexed_at.as_deref().unwrap_or("never")
    );
    println!("Summary: {}", brief.summary);
    if quiet {
        return;
    }

    if !brief.relevant_files.is_empty() {
        println!("\nRelevant files:");
        for file in &brief.relevant_files {
            println!("  {:.2} {}", file.score, file.path);
            for symbol in &file.symbols {
                println!("    {} ({}:{})", symbol.name, symbol.kind, symbol.line);
            }
            if !file.why.is_empty() {
                println!("    why: {}", file.why.join("; "));
            }
        }
    }

    if !brief.impact.changed.is_empty()
        || !brief.impact.direct.is_empty()
        || !brief.impact.transitive.is_empty()
        || !brief.impact.tests.is_empty()
        || !brief.impact.services.is_empty()
    {
        let projected = brief
            .warnings
            .iter()
            .any(|warning| warning.contains("not Git-discovered"));
        println!(
            "\nImpact{}:",
            if projected {
                " (projected from task intent)"
            } else {
                ""
            }
        );
        print_list("changed", &brief.impact.changed);
        print_list("direct", &brief.impact.direct);
        print_list("transitive", &brief.impact.transitive);
        print_list("tests", &brief.impact.tests);
        print_list("services", &brief.impact.services);
    }

    if !brief.hotspots.is_empty() {
        println!("\nHotspots:");
        for hotspot in &brief.hotspots {
            println!(
                "  {:.1} {} — {}",
                hotspot.score, hotspot.path, hotspot.reason
            );
        }
    }

    if !brief.findings.is_empty() {
        println!("\nFindings:");
        for finding in &brief.findings {
            let location = if finding.line > 0 {
                format!("{}:{}", finding.file, finding.line)
            } else {
                finding.file.clone()
            };
            println!(
                "  {} {} {} {} ({})",
                finding.severity.to_uppercase(),
                finding.rule,
                location,
                finding.message,
                finding.confidence
            );
        }
    }

    if !brief.architecture.is_empty() {
        println!("\nArchitecture:");
        for item in &brief.architecture {
            println!(
                "  {} {}: {} -> {}: {}",
                item.severity.to_uppercase(),
                item.rule,
                item.source,
                item.target,
                item.description
            );
        }
    }

    if !brief.next_queries.is_empty() {
        println!("\nNext queries:");
        for query in &brief.next_queries {
            println!("  {query}");
        }
    }

    if !brief.warnings.is_empty() {
        println!("\nWarnings:");
        for warning in &brief.warnings {
            println!("  {warning}");
        }
    }

    println!(
        "\n~{} tokens{}",
        brief.estimated_tokens,
        if brief.truncated { " (truncated)" } else { "" }
    );
}

fn print_list(label: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    println!("  {label}:");
    for item in items {
        println!("    {item}");
    }
}
