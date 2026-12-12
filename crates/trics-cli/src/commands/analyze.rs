//! Unified analysis and report rendering commands.

use std::path::Path;

use anyhow::Context as _;
use trics_core::models::FindingStatus;
use trics_core::report::Report;
use trics_engine::EngineOptions;

use crate::args::{AnalyzeArgs, Format, ReportArgs};
use crate::context::Context;
use crate::output::{
    blocked, count_by_severity, highest, parse_severity, print_warnings, resolved_format,
};
use trics_core::Store as _;

pub async fn analyze(cli: &crate::args::Cli, args: AnalyzeArgs) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let mut context = Context::load(Path::new(&args.path), true)?;
    let any_selected = args.atlas || args.lens || args.guard;
    let options = EngineOptions {
        atlas: if any_selected { args.atlas } else { true },
        lens: if any_selected { args.lens } else { true },
        guard: if any_selected { args.guard } else { true },
        changed_only: args.changed && !args.full,
        offline: args.offline || context.config.guard.osv.offline,
        update_db: args.update_db,
        include_images: !args.no_images,
        include_layers: args.include_layers,
        include_dependencies: !args.no_deps,
        full_index: args.full,
    };
    let fail_on = args
        .fail_on
        .as_deref()
        .map(parse_severity)
        .transpose()?
        .unwrap_or(context.config.guard.fail_on);
    let report = trics_engine::analyze(
        &mut context.project,
        &context.config,
        &context.store,
        &options,
        &context.paths.cache_dir,
    )
    .await?;
    render_report(&report, format, args.output.as_deref(), cli.quiet)?;
    let blocked = blocked(highest(&report.findings), fail_on);
    print_warnings(&report.guard.warnings);
    for error in &report.engine_errors {
        eprintln!("engine error [{}]: {}", error.engine, error.message);
    }
    Ok(if blocked { 1 } else { 0 })
}

pub fn report(cli: &crate::args::Cli, args: ReportArgs) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let run = match &args.run {
        Some(id) => context.store.get_analysis(id)?,
        None => context
            .store
            .list_analyses(&context.project.id, 1)?
            .into_iter()
            .next(),
    };
    let Some(run) = run else {
        anyhow::bail!("no analysis run found; run `trics analyze .` first");
    };
    if run.summary.is_null() || run.status != "completed" {
        anyhow::bail!(
            "analysis run {} has no completed report (status: {})",
            run.id,
            run.status
        );
    }
    let report: Report = serde_json::from_value(run.summary.clone())
        .with_context(|| format!("analysis run {} did not contain a valid report", run.id))?;
    render_report(&report, format, args.output.as_deref(), cli.quiet)?;
    Ok(0)
}

fn render_report(
    report: &Report,
    format: Format,
    output: Option<&str>,
    quiet: bool,
) -> anyhow::Result<()> {
    let content = match format {
        Format::Json => Some(trics_engine::render::render_json(report)?),
        Format::Markdown => Some(trics_engine::render::render_markdown(report)),
        Format::Html => Some(trics_engine::render::render_html(report)),
        Format::Sarif => Some(serde_json::to_string_pretty(
            &trics_guard::sarif::to_sarif(&report.findings, trics_core::VERSION),
        )?),
        Format::Mermaid | Format::Dot => {
            anyhow::bail!("report supports human, json, markdown, html or sarif output")
        }
        Format::Human => None,
    };
    if let Some(path) = output {
        let content = content.clone().unwrap_or_else(|| {
            if Path::new(path)
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("html"))
            {
                trics_engine::render::render_html(report)
            } else {
                trics_engine::render::render_markdown(report)
            }
        });
        std::fs::write(path, content).with_context(|| format!("write report {path}"))?;
        if format != Format::Json && !quiet {
            println!("Report written to {path}");
        }
    }
    if let Some(content) = content {
        println!("{content}");
        return Ok(());
    }
    if quiet {
        return Ok(());
    }
    let counts = count_by_severity(&report.findings);
    println!("TRICS analysis — {} ({})", report.project.name, report.mode);
    println!(
        "  Atlas: {} files, {} symbols, {} cycles, {} architecture violations",
        report.atlas.files,
        report.atlas.symbols,
        report.atlas.cycles.len(),
        report.atlas.violations.len()
    );
    println!(
        "  Lens:  {} containers, {} anomalies, Docker available: {}",
        report.lens.containers.len(),
        report.lens.anomalies.len(),
        report.lens.available
    );
    println!(
        "  Guard: {} files, {} dependencies, OSV available: {}",
        report.guard.files_scanned,
        report.guard.dependency_inventory.packages.len(),
        report.guard.osv_available
    );
    println!(
        "  Findings: {} open ({} critical, {} high, {} medium, {} low)",
        report
            .findings
            .iter()
            .filter(|finding| finding.status == FindingStatus::Open)
            .count(),
        counts[0],
        counts[1],
        counts[2],
        counts[3]
    );
    println!(
        "  Risk index: {:.1}/100 — heuristic",
        report.risk.composite_index.unwrap_or(0.0)
    );
    if !report.changed_files.is_empty() {
        println!("  Changed files: {}", report.changed_files.len());
    }
    if let Some(impact) = &report.atlas.impact {
        println!(
            "  Impact: {} direct, {} transitive dependents, {} suggested tests",
            impact.direct_dependents.len(),
            impact.transitive_dependents.len(),
            impact.affected_tests.len()
        );
    }
    if !report.correlations.is_empty() {
        println!("\nCross-engine signals:");
        for correlation in report.correlations.iter().take(10) {
            println!("  [{}] {}", correlation.kind, correlation.title);
        }
    }
    if !report.findings.is_empty() {
        println!("\nTop findings:");
        for finding in report
            .findings
            .iter()
            .filter(|finding| finding.status == FindingStatus::Open)
            .take(15)
        {
            let location = match (&finding.file_path, finding.line) {
                (Some(path), Some(line)) => format!("{path}:{line}"),
                (Some(path), None) => path.clone(),
                _ => finding.scope.clone().unwrap_or_else(|| "project".into()),
            };
            println!(
                "  {:?} {} — {} ({location})",
                finding.severity, finding.rule_id, finding.title
            );
        }
    }
    if !report.actions.is_empty() {
        println!("\nActions:");
        for action in &report.actions {
            println!(
                "  [{}] {} — {}",
                action.priority, action.title, action.detail
            );
        }
    }
    if !report.limitations.is_empty() {
        println!("\nLimitations:");
        for limitation in &report.limitations {
            println!("  - {limitation}");
        }
    }
    if !report.guard.osv_available && !report.guard.dependency_inventory.packages.is_empty() {
        println!("\nWARNING: dependency vulnerability data was unavailable; risk is unverified.");
    }
    Ok(())
}
