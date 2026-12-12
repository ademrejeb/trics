//! Guard commands: secrets, dependencies, staged scans, hooks and custom rules.

use std::path::Path;

use trics_core::models::{now, Engine, FindingStatus, ScanRun, Severity};
use trics_guard::{deps, sarif, GuardOptions};

use crate::args::{Format, GuardCommand, GuardScanArgs};
use crate::context::Context;
use crate::output::{
    blocked, count_by_severity, highest, human_findings, parse_severity, print_json,
    print_warnings, resolved_format,
};
use trics_core::Store as _;

pub async fn run(cli: &crate::args::Cli, command: GuardCommand) -> anyhow::Result<i32> {
    match command {
        GuardCommand::Scan(args) => scan(cli, args, false).await,
        GuardCommand::Secrets { staged, history } => secrets(cli, staged, history).await,
        GuardCommand::Deps { offline, update_db } => dependencies(cli, offline, update_db).await,
        GuardCommand::Diff => {
            scan(
                cli,
                GuardScanArgs {
                    path: ".".into(),
                    staged: true,
                    changed: false,
                    history: false,
                    offline: false,
                    update_db: false,
                    no_deps: true,
                    fail_on: None,
                },
                true,
            )
            .await
        }
        GuardCommand::Hook { command } => crate::commands::admin::hook(cli, command),
        GuardCommand::Rules => rules(cli),
        GuardCommand::Baseline { output } => baseline(cli, &output),
    }
}

fn baseline(cli: &crate::args::Cli, output: &str) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let findings = context
        .store
        .list_findings(&context.project.id, &Default::default())?;
    let fingerprints: Vec<String> = findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .map(|finding| finding.fingerprint.clone())
        .collect();
    let path = if Path::new(output).is_absolute() {
        std::path::PathBuf::from(output)
    } else {
        Path::new(&context.project.root).join(output)
    };
    trics_guard::baseline::write(&path, &fingerprints)?;
    if format == Format::Json {
        print_json(&serde_json::json!({
            "baseline": path,
            "fingerprints": fingerprints.len(),
        }))?;
    } else if !cli.quiet {
        println!(
            "Wrote {} fingerprint(s) to {}",
            fingerprints.len(),
            path.display()
        );
        println!(
            "Set `guard.baseline` to this path (relative paths resolve from the project root)."
        );
    }
    Ok(0)
}

async fn scan(cli: &crate::args::Cli, args: GuardScanArgs, diff: bool) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let mut context = Context::load(Path::new(&args.path), true)?;
    let git = context.git.clone();
    let changed = if args.changed || diff {
        Some(context.git_changed())
    } else {
        None
    };
    let options = GuardOptions {
        staged: args.staged || diff,
        changed,
        history: args.history,
        offline: args.offline || context.config.guard.osv.offline,
        update_db: args.update_db,
        include_dependencies: !args.no_deps,
        fail_on: args
            .fail_on
            .as_deref()
            .map(parse_severity)
            .transpose()?
            .or(Some(context.config.guard.fail_on)),
    };
    let started = now();
    let report = trics_guard::scan(
        &context.project,
        &context.config,
        &options,
        git.as_ref(),
        &context.paths.cache_dir,
    )?;
    let open: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .cloned()
        .collect();
    let fail_on = options.fail_on.unwrap_or(Severity::High);
    let blocked = blocked(highest(&report.findings), fail_on);
    let scan = ScanRun {
        id: uuid::Uuid::new_v4().to_string(),
        project_id: context.project.id.clone(),
        engine: Engine::Guard,
        started_at: started,
        finished_at: Some(now()),
        status: "completed".into(),
        finding_count: open.len(),
        metadata: serde_json::json!({
            "staged": options.staged,
            "changed": options.changed.is_some(),
            "offline": options.offline,
            "osv_available": report.osv.available,
            "files_scanned": report.files_scanned,
        }),
    };
    context.store.insert_scan(&scan)?;
    context.store.upsert_findings(&report.findings)?;
    if options.changed.is_none() && !options.staged {
        let seen: Vec<String> = report
            .findings
            .iter()
            .map(|finding| finding.fingerprint.clone())
            .collect();
        context
            .store
            .reconcile_findings(&context.project.id, Engine::Guard, &seen)?;
    }
    context.project.last_analysis_at = Some(now());
    context.store.update_project(&context.project)?;
    match format {
        Format::Json => print_json(&serde_json::json!({
            "scan": scan,
            "findings": report.findings,
            "files_scanned": report.files_scanned,
            "warnings": report.warnings,
            "osv": report.osv,
            "counts": {
                "secrets": report.secrets_found,
                "code": report.code_findings,
                "docker": report.docker_findings,
                "iac": report.iac_findings,
                "dependencies": report.dependency_findings,
            },
        }))?,
        Format::Sarif => print_json(&sarif::to_sarif(&report.findings, trics_core::VERSION))?,
        Format::Markdown | Format::Html => {
            print_json(&report.findings)?;
        }
        _ => {
            if cli.quiet {
                return Ok(if blocked { 1 } else { 0 });
            }
            human_findings(&report.findings);
            let counts = count_by_severity(&report.findings);
            println!(
                "\n{} file(s) scanned. {} critical, {} high, {} medium, {} low open.",
                report.files_scanned, counts[0], counts[1], counts[2], counts[3]
            );
            println!(
                "Dependency vulnerabilities: {} package(s); OSV available: {} — {}",
                report.inventory.packages.len(),
                report.osv.available,
                report.osv.message
            );
            print_warnings(&report.warnings);
            if blocked {
                println!("\nPolicy: failing because findings meet or exceed `{fail_on:?}`.");
            }
        }
    }
    Ok(if blocked { 1 } else { 0 })
}

async fn secrets(cli: &crate::args::Cli, staged: bool, history: bool) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, true)?;
    let mut config = context.config.clone();
    config.guard.scan_code = false;
    config.guard.scan_docker = false;
    config.guard.scan_iac = false;
    config.guard.scan_dependencies = false;
    config.guard.scan_secrets = true;
    let options = GuardOptions {
        staged,
        changed: None,
        history,
        offline: true,
        update_db: false,
        include_dependencies: false,
        fail_on: Some(config.guard.fail_on),
    };
    let report = trics_guard::scan(
        &context.project,
        &config,
        &options,
        context.git.as_ref(),
        &context.paths.cache_dir,
    )?;
    let findings: Vec<_> = report
        .findings
        .into_iter()
        .filter(|finding| finding.rule_id.starts_with("GUARD-SECRET"))
        .collect();
    context.store.upsert_findings(&findings)?;
    match format {
        Format::Json => print_json(&findings)?,
        Format::Sarif => print_json(&sarif::to_sarif(&findings, trics_core::VERSION))?,
        _ => human_findings(&findings),
    }
    Ok(if blocked(highest(&findings), config.guard.fail_on) {
        1
    } else {
        0
    })
}

async fn dependencies(
    cli: &crate::args::Cli,
    offline: bool,
    update_db: bool,
) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, true)?;
    let inventory = deps::scan_inventory(Path::new(&context.project.root))?;
    let result = deps::scan_vulnerabilities(
        &context.project.id,
        &inventory,
        &context.config,
        &context.paths.cache_dir,
        offline || context.config.guard.osv.offline,
        update_db,
    );
    context
        .store
        .replace_packages(&context.project.id, &inventory.packages)?;
    context.store.upsert_findings(&result.findings)?;
    if format == Format::Json {
        print_json(&serde_json::json!({
            "inventory": inventory,
            "status": result.status,
            "warnings": result.warnings,
            "findings": result.findings,
        }))?;
    } else {
        println!(
            "{} package(s) across {} lockfile(s). OSV available: {} — {}",
            inventory.packages.len(),
            inventory.lockfiles.len(),
            result.status.available,
            result.status.message
        );
        human_findings(&result.findings);
        print_warnings(&inventory.warnings);
        print_warnings(&result.warnings);
        if !result.status.available {
            println!("\nDependency risk is UNVERIFIED. This is not a clean scan.");
        }
    }
    Ok(
        if result.findings.iter().any(|finding| {
            finding.status == FindingStatus::Open
                && finding.severity >= context.config.guard.fail_on
        }) {
            1
        } else {
            0
        },
    )
}

fn rules(cli: &crate::args::Cli) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, true)?;
    let rules = &context.config.guard.rules;
    if format == Format::Json {
        print_json(rules)?;
    } else if rules.is_empty() {
        println!("No custom rules configured. Built-in Guard rules cover secrets, code patterns, Docker/Compose and IaC.");
    } else {
        for rule in rules {
            println!(
                "{}  {:?}  {:<30}  {}",
                rule.id,
                rule.severity,
                rule.name,
                if rule.enabled { "enabled" } else { "disabled" }
            );
            println!("    pattern: {}", rule.pattern);
            println!("    files:   {}", rule.file_patterns.join(", "));
            if !rule.remediation.is_empty() {
                println!("    fix:     {}", rule.remediation);
            }
        }
    }
    Ok(0)
}
