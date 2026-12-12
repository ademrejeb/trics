//! Stable JSON protocol consumed by the VS Code extension (and other editors).
//! The extension never re-implements analysis; it shells out to this command.

use trics_core::models::{Finding, FindingStatus};
use trics_core::Store as _;
use trics_engine::EngineOptions;
use trics_integrations::protocol::{EditorAnalysis, EditorDiagnostic};

use crate::context::Context;
use crate::output::print_json;

pub async fn editor(_cli: &crate::args::Cli, run_analysis: bool) -> anyhow::Result<i32> {
    let mut context = Context::load(std::env::current_dir()?, false)?;
    if run_analysis {
        let options = EngineOptions {
            changed_only: true,
            include_images: false,
            include_layers: false,
            ..Default::default()
        };
        trics_engine::analyze(
            &mut context.project,
            &context.config,
            &context.store,
            &options,
            &context.paths.cache_dir,
        )
        .await?;
    }
    let findings = context
        .store
        .list_findings(&context.project.id, &Default::default())?;
    let changed = context.git_changed();
    let diagnostics = findings.iter().filter_map(diagnostic).collect::<Vec<_>>();
    let open = findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .count();
    let analysis = EditorAnalysis {
        protocol_version: EditorAnalysis::VERSION,
        project: context.project.name.clone(),
        root: context.project.root.clone(),
        generated_at: trics_core::models::now(),
        diagnostics,
        changed_files: changed,
        summary: format!(
            "{open} open finding(s); project {}; latest analysis {}",
            context.project.name,
            context
                .project
                .last_analysis_at
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| "never".into())
        ),
    };
    print_json(&analysis)?;
    Ok(0)
}

fn diagnostic(finding: &Finding) -> Option<EditorDiagnostic> {
    let file = finding.file_path.as_deref()?;
    if file.starts_with("git:") {
        return None;
    }
    Some(EditorDiagnostic {
        fingerprint: finding.fingerprint.clone(),
        file: file.to_string(),
        line: finding.line.unwrap_or(1).max(1),
        column: finding.column.unwrap_or(1).max(1),
        severity: finding.severity.as_str().to_string(),
        engine: finding.engine.as_str().to_string(),
        rule_id: finding.rule_id.clone(),
        message: format!("{} — {}", finding.title, finding.evidence),
        evidence: finding.evidence.clone(),
        remediation: finding.remediation.clone(),
        suppressed: finding.status != FindingStatus::Open,
    })
}
