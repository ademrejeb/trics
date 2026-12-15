//! TRICS unified engineering intelligence.
//!
//! This crate orchestrates Atlas, Lens and Guard over one project, persists the
//! result, correlates only evidence-backed facts, and produces a transparent
//! report. Engines are optional and one failing does not abort the others.

pub mod correlate;
pub mod render;

use std::path::{Path, PathBuf};

use chrono::Utc;
use trics_core::config::Config;
use trics_core::errors::{TricsError, TricsResult};
use trics_core::models::{
    now, AnalysisRun, ComposeService, Finding, FindingStatus, MetricSample, Project, ScanRun,
    Severity,
};
use trics_core::report::{
    AtlasSummary, EngineError, GuardSummary, IndexingReport, LensSummary, RecommendedAction,
    Report, RiskComponent, RiskSummary,
};
use trics_core::Store;
use trics_guard::GuardOptions;
use trics_integrations::GitRepo;

#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub atlas: bool,
    pub lens: bool,
    pub guard: bool,
    /// Scan only Git-changed files where the engine can.
    pub changed_only: bool,
    pub offline: bool,
    pub update_db: bool,
    pub include_images: bool,
    pub include_layers: bool,
    pub include_dependencies: bool,
    /// Force a full Atlas re-index even in change-focused runs.
    pub full_index: bool,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            atlas: true,
            lens: true,
            guard: true,
            changed_only: false,
            offline: false,
            update_db: false,
            include_images: true,
            include_layers: false,
            include_dependencies: true,
            full_index: false,
        }
    }
}

pub async fn analyze(
    project: &mut Project,
    config: &Config,
    store: &dyn Store,
    options: &EngineOptions,
    cache_dir: &Path,
) -> TricsResult<Report> {
    let started = Utc::now();
    let mode = if options.changed_only {
        "changed".to_string()
    } else {
        "full".to_string()
    };
    let mut run = AnalysisRun {
        id: uuid::Uuid::new_v4().to_string(),
        project_id: project.id.clone(),
        mode: mode.clone(),
        started_at: started,
        finished_at: None,
        status: "running".to_string(),
        summary: serde_json::Value::Null,
    };
    store.insert_analysis(&run)?;

    let result = analyze_inner(project, config, store, options, cache_dir).await;
    match result {
        Ok(report) => {
            run.finished_at = Some(Utc::now());
            run.status = "completed".to_string();
            run.summary = serde_json::to_value(&report).unwrap_or(serde_json::Value::Null);
            store.update_analysis(&run)?;
            project.last_analysis_at = Some(Utc::now());
            project.updated_at = Utc::now();
            store.update_project(project)?;
            Ok(report)
        }
        Err(error) => {
            run.finished_at = Some(Utc::now());
            run.status = "failed".to_string();
            run.summary = serde_json::json!({ "error": error.to_string() });
            let _ = store.update_analysis(&run);
            Err(error)
        }
    }
}

async fn analyze_inner(
    project: &Project,
    config: &Config,
    store: &dyn Store,
    options: &EngineOptions,
    cache_dir: &Path,
) -> TricsResult<Report> {
    let root = PathBuf::from(&project.root);
    if !root.is_dir() {
        return Err(TricsError::invalid(format!(
            "project root {} no longer exists",
            project.root
        )));
    }
    let git = GitRepo::discover(&root);
    let changed_files = git
        .as_ref()
        .and_then(|git| git.changed_files().ok())
        .map(|changed| changed.all())
        .unwrap_or_default();
    let mut engine_errors = Vec::new();
    let mut limitations = vec![
        "Import and call edges are resolved heuristically where semantic resolution is unavailable; confidence is reported per edge.".to_string(),
        "Docker metrics require a reachable daemon; Compose analysis works without one.".to_string(),
        "OSV vulnerability data is network-dependent; an unavailable database is reported as unverified, never as clean.".to_string(),
        "Compose relationships are configuration-derived unless explicitly labelled runtime.".to_string(),
        "No AI service is required or contacted.".to_string(),
    ];

    // ---- Atlas ---------------------------------------------------------
    let mut atlas = AtlasSummary::default();
    let mut atlas_findings = Vec::new();
    let mut compose_services: Vec<ComposeService> = Vec::new();
    let atlas_scan_id = uuid::Uuid::new_v4().to_string();
    let atlas_started = Utc::now();
    if options.atlas && config.atlas.enabled {
        let index_options = trics_atlas::IndexOptions {
            full: options.full_index,
            ..Default::default()
        };
        match trics_atlas::index_project(project, config, store, &index_options) {
            Ok(index) => {
                atlas = AtlasSummary {
                    files: index.files,
                    parsed_files: index.parsed,
                    symbols: index.symbols,
                    edges: index.edges,
                    languages: index.languages.clone(),
                    indexing: IndexingReport {
                        mode: if options.changed_only {
                            "changed".into()
                        } else {
                            "incremental".into()
                        },
                        duration_ms: index.duration_ms,
                        parsed: index.parsed,
                        unchanged: index.unchanged,
                        deleted: index.deleted,
                        errors: index.errors,
                    },
                    ..Default::default()
                };
                let graph = trics_atlas::CodeGraph::from_store(store, &project.id)?;
                atlas.cycles = trics_atlas::detect_cycles(&graph);
                atlas.hotspots = trics_atlas::hotspots(&graph);
                let rules = trics_atlas::load_architecture_rules(&root, config);
                atlas.violations = trics_atlas::architecture_violations(&graph, &rules);
                let symbols = store.list_symbols(&project.id)?;
                let files = store.list_files(&project.id)?;
                atlas.dead_code = trics_atlas::dead_code(&symbols, &graph, &files);
                atlas.dead_code.truncate(200);
                atlas.parse_issues = trics_atlas::queries::parse_issues(&files);
                let service_names: Vec<String> = trics_lens::compose::discover(&root)
                    .1
                    .into_iter()
                    .map(|service| service.name)
                    .collect();
                if !changed_files.is_empty() {
                    atlas.impact =
                        Some(trics_atlas::impact(&graph, &changed_files, &service_names));
                }
                atlas_findings =
                    trics_atlas::queries::architecture_findings(&project.id, &atlas.violations);
            }
            Err(error) => {
                engine_errors.push(EngineError {
                    engine: "atlas".into(),
                    message: error.to_string(),
                });
            }
        }
    } else {
        limitations.push("Atlas analysis was disabled for this run.".to_string());
    }
    let atlas_scan = ScanRun {
        id: atlas_scan_id,
        project_id: project.id.clone(),
        engine: trics_core::models::Engine::Atlas,
        started_at: atlas_started,
        finished_at: Some(Utc::now()),
        status: if engine_errors.iter().any(|error| error.engine == "atlas") {
            "failed".into()
        } else {
            "completed".into()
        },
        finding_count: atlas_findings.len(),
        metadata: serde_json::json!({
            "files": atlas.files,
            "symbols": atlas.symbols,
            "edges": atlas.edges,
            "cycles": atlas.cycles.len(),
        }),
    };
    store.insert_scan(&atlas_scan)?;

    // ---- Lens ----------------------------------------------------------
    let mut lens_summary = LensSummary {
        available: false,
        ..Default::default()
    };
    let mut lens_findings = Vec::new();
    let mut anomalies = Vec::new();
    let lens_started = Utc::now();

    if options.lens && config.lens.enabled {
        let client =
            match trics_lens::LensClient::connect(config.lens.docker_context.as_deref()).await {
                Ok(client) => Some(client),
                Err(error) => {
                    engine_errors.push(EngineError {
                        engine: "lens".into(),
                        message: error.to_string(),
                    });
                    None
                }
            };
        if let Some(client) = client {
            let snapshot = client
                .snapshot(
                    &root,
                    config.lens.include_stopped,
                    options.include_images,
                    options.include_layers,
                    std::time::Duration::from_millis(50),
                )
                .await;
            compose_services = snapshot.services.clone();
            lens_summary = LensSummary {
                available: snapshot.probe.available,
                error: if snapshot.probe.available {
                    None
                } else {
                    Some(snapshot.probe.message.clone())
                },
                containers: snapshot.containers.clone(),
                images: snapshot.images.clone(),
                services: snapshot.services.clone(),
                compose_files: snapshot.compose_files.clone(),
                warnings: snapshot.warnings.clone(),
                anomalies: Vec::new(),
            };
            if snapshot.probe.available {
                // Samples must exist in previous history for sustained anomalies.
                let mut history = Vec::new();
                for container in &snapshot.containers {
                    if let Ok(samples) = store.list_metric_samples(&project.id, &container.id, 50) {
                        history.extend(samples);
                    }
                }
                anomalies.extend(trics_lens::anomalies(
                    &snapshot.containers,
                    &history,
                    &config.lens,
                ));
                lens_summary.anomalies = anomalies.clone();
                store.replace_containers(&project.id, &snapshot.containers)?;
                store.replace_images(&project.id, &snapshot.images)?;
                store.replace_compose_services(&project.id, &snapshot.services)?;
                let samples: Vec<MetricSample> = snapshot
                    .containers
                    .iter()
                    .filter(|container| container.state == "running")
                    .map(|container| MetricSample {
                        project_id: project.id.clone(),
                        container_id: container.id.clone(),
                        sampled_at: container.sampled_at.unwrap_or_else(now),
                        cpu_percent: container.cpu_percent,
                        memory_used: container.memory_used,
                        memory_limit: container.memory_limit,
                        network_rx: container.network_rx,
                        network_tx: container.network_tx,
                    })
                    .collect();
                store.insert_metric_samples(&samples)?;
                store.prune_metric_samples(&project.id, config.lens.retention_samples)?;
                lens_findings = trics_lens::security_findings(&project.id, &snapshot.containers);
                for finding in &mut lens_findings {
                    finding.fingerprint();
                }
            } else {
                limitations.push(
                    "Docker daemon unavailable: container, image, metric and runtime security checks were skipped; Compose configuration was still analyzed by Guard.".to_string(),
                );
            }
        }
    } else {
        limitations.push("Lens analysis was disabled for this run.".to_string());
    }
    if compose_services.is_empty() {
        compose_services = trics_lens::compose::discover(&root).1;
    }
    let lens_ok = lens_summary.available;
    let lens_scan = ScanRun {
        id: uuid::Uuid::new_v4().to_string(),
        project_id: project.id.clone(),
        engine: trics_core::models::Engine::Lens,
        started_at: lens_started,
        finished_at: Some(Utc::now()),
        status: if options.lens && config.lens.enabled && lens_ok {
            "completed".into()
        } else {
            "skipped".into()
        },
        finding_count: lens_findings.len(),
        metadata: serde_json::json!({
            "available": lens_summary.available,
            "containers": lens_summary.containers.len(),
            "images": lens_summary.images.len(),
            "services": lens_summary.services.len(),
            "anomalies": lens_summary.anomalies.len(),
        }),
    };
    store.insert_scan(&lens_scan)?;

    // ---- Guard ---------------------------------------------------------
    let mut guard_findings = Vec::new();
    let mut guard_summary = GuardSummary::default();
    let guard_started = Utc::now();
    let mut guard_ok = false;
    if options.guard && config.guard.enabled {
        let guard_options = GuardOptions {
            staged: false,
            changed: if options.changed_only && !changed_files.is_empty() {
                Some(changed_files.clone())
            } else {
                None
            },
            history: config.guard.scan_history,
            offline: options.offline,
            update_db: options.update_db,
            include_dependencies: options.include_dependencies,
            fail_on: Some(config.guard.fail_on),
        };
        match trics_guard::scan(project, config, &guard_options, git.as_ref(), cache_dir) {
            Ok(report) => {
                guard_findings = report.findings;
                guard_summary = GuardSummary {
                    files_scanned: report.files_scanned,
                    secrets_found: report.secrets_found,
                    code_findings: report.code_findings,
                    docker_findings: report.docker_findings,
                    iac_findings: report.iac_findings,
                    dependency_inventory: report.inventory.clone(),
                    osv_available: report.osv.available,
                    osv_message: report.osv.message.clone(),
                    warnings: report.warnings.clone(),
                    scan_id: None,
                };
                guard_ok = true;
                if !report.inventory.packages.is_empty() {
                    store.replace_packages(&project.id, &report.inventory.packages)?;
                }
            }
            Err(error) => {
                engine_errors.push(EngineError {
                    engine: "guard".into(),
                    message: error.to_string(),
                });
            }
        }
    } else {
        limitations.push("Guard analysis was disabled for this run.".to_string());
    }
    let scan = ScanRun {
        id: uuid::Uuid::new_v4().to_string(),
        project_id: project.id.clone(),
        engine: trics_core::models::Engine::Guard,
        started_at: guard_started,
        finished_at: Some(Utc::now()),
        status: if guard_ok {
            "completed".into()
        } else if options.guard && config.guard.enabled {
            "failed".into()
        } else {
            "skipped".into()
        },
        finding_count: guard_findings.len(),
        metadata: serde_json::json!({
            "osv_available": guard_summary.osv_available,
            "dependencies": guard_summary.dependency_inventory.packages.len(),
        }),
    };
    store.insert_scan(&scan)?;
    guard_summary.scan_id = Some(scan.id.clone());

    // ---- persist findings ---------------------------------------------
    let mut findings: Vec<Finding> = Vec::new();
    findings.extend(atlas_findings);
    findings.extend(lens_findings);
    findings.extend(guard_findings);
    for finding in &mut findings {
        finding.fingerprint();
    }
    findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
    findings.dedup_by(|left, right| left.fingerprint == right.fingerprint);
    store.upsert_findings(&findings)?;
    if options.atlas && config.atlas.enabled {
        let seen: Vec<String> = findings
            .iter()
            .filter(|finding| finding.engine == trics_core::models::Engine::Atlas)
            .map(|finding| finding.fingerprint.clone())
            .collect();
        store.reconcile_findings(&project.id, trics_core::models::Engine::Atlas, &seen)?;
    }
    if options.lens && config.lens.enabled && lens_ok {
        let seen: Vec<String> = findings
            .iter()
            .filter(|finding| finding.engine == trics_core::models::Engine::Lens)
            .map(|finding| finding.fingerprint.clone())
            .collect();
        store.reconcile_findings(&project.id, trics_core::models::Engine::Lens, &seen)?;
    }
    // A changed-only Guard scan only sees part of the project; reconciling
    // against that partial set would falsely close findings in untouched files.
    if guard_ok && !(options.changed_only && !changed_files.is_empty()) {
        let seen: Vec<String> = findings
            .iter()
            .filter(|finding| finding.engine == trics_core::models::Engine::Guard)
            .map(|finding| finding.fingerprint.clone())
            .collect();
        store.reconcile_findings(&project.id, trics_core::models::Engine::Guard, &seen)?;
    }

    let correlations = if config.analysis.correlate_engines {
        correlate::build(
            &findings,
            &changed_files,
            atlas.impact.as_ref(),
            &compose_services,
            &lens_summary.containers,
        )
    } else {
        Vec::new()
    };
    let risk = risk_summary(&findings, &atlas, &lens_summary, &correlations);
    let actions = recommendations(&findings, &atlas, &lens_summary, &changed_files);
    if !guard_summary.osv_available
        && options.guard
        && config.guard.enabled
        && config.guard.scan_dependencies
    {
        limitations.push(
            "Dependency vulnerability status is NOT verified: OSV data was unavailable or stale. Treat dependency risk as unknown."
                .to_string(),
        );
    }
    if !atlas.parse_issues.is_empty() {
        limitations.push(format!(
            "{} files parsed with warnings; Atlas coverage is partial for those files.",
            atlas.parse_issues.len()
        ));
    }
    if !lens_summary.available && options.lens && config.lens.enabled {
        limitations.push(
            "Lens unavailable: no live container metrics or runtime security findings were produced."
                .to_string(),
        );
    }

    Ok(Report {
        version: env!("CARGO_PKG_VERSION").to_string(),
        project: project.clone(),
        generated_at: now(),
        mode: if options.changed_only {
            "changed".into()
        } else {
            "full".into()
        },
        changed_files: changed_files.clone(),
        atlas,
        lens: lens_summary,
        guard: guard_summary,
        findings,
        correlations,
        risk,
        actions,
        limitations,
        engine_errors,
    })
}

fn risk_summary(
    findings: &[Finding],
    atlas: &AtlasSummary,
    lens: &LensSummary,
    correlations: &[trics_core::report::Correlation],
) -> RiskSummary {
    let mut counts = [0usize; 5];
    for finding in findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
    {
        counts[match finding.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Informational => 4,
        }] += 1;
    }
    let architecture = atlas.violations.len() as f64;
    let cycles = atlas.cycles.len() as f64;
    let anomalies = lens.anomalies.len() as f64;
    let components = vec![
        RiskComponent {
            name: "critical-findings".into(),
            raw: counts[0] as f64,
            weight: 10.0,
            contribution: counts[0] as f64 * 10.0,
            detail: "Open critical findings across all engines.".into(),
        },
        RiskComponent {
            name: "high-findings".into(),
            raw: counts[1] as f64,
            weight: 5.0,
            contribution: counts[1] as f64 * 5.0,
            detail: "Open high findings across all engines.".into(),
        },
        RiskComponent {
            name: "medium-findings".into(),
            raw: counts[2] as f64,
            weight: 2.0,
            contribution: counts[2] as f64 * 2.0,
            detail: "Open medium findings across all engines.".into(),
        },
        RiskComponent {
            name: "low-findings".into(),
            raw: counts[3] as f64,
            weight: 1.0,
            contribution: counts[3] as f64,
            detail: "Open low findings across all engines.".into(),
        },
        RiskComponent {
            name: "architecture-violations".into(),
            raw: architecture,
            weight: 3.0,
            contribution: architecture * 3.0,
            detail: "Configured architecture boundary violations.".into(),
        },
        RiskComponent {
            name: "dependency-cycles".into(),
            raw: cycles,
            weight: 3.0,
            contribution: cycles * 3.0,
            detail: "File-level dependency cycles detected by Atlas.".into(),
        },
        RiskComponent {
            name: "container-anomalies".into(),
            raw: anomalies,
            weight: 4.0,
            contribution: anomalies * 4.0,
            detail: "Sustained or restart-based Docker anomalies.".into(),
        },
        RiskComponent {
            name: "cross-engine-correlations".into(),
            raw: correlations.len() as f64,
            weight: 2.0,
            contribution: correlations.len() as f64 * 2.0,
            detail: "Evidence-backed links between changes, services and findings.".into(),
        },
    ];
    let total: f64 = components
        .iter()
        .map(|component| component.contribution)
        .sum();
    RiskSummary {
        components,
        composite_index: Some((total.min(100.0) * 10.0).round() / 10.0),
        critical: counts[0],
        high: counts[1],
        medium: counts[2],
        low: counts[3],
        informational: counts[4],
        explanation: "Heuristic weighted sum: critical×10 + high×5 + medium×2 + low×1 + architecture×3 + cycles×3 + anomalies×4 + correlations×2, capped at 100. This is an explainable prioritisation index, not a validated security metric.".into(),
    }
}

fn recommendations(
    findings: &[Finding],
    atlas: &AtlasSummary,
    lens: &LensSummary,
    changed: &[String],
) -> Vec<RecommendedAction> {
    let mut actions = Vec::new();
    let critical = findings
        .iter()
        .filter(|finding| {
            finding.status == FindingStatus::Open && finding.severity == Severity::Critical
        })
        .count();
    let high = findings
        .iter()
        .filter(|finding| {
            finding.status == FindingStatus::Open && finding.severity == Severity::High
        })
        .count();
    if critical + high > 0 {
        actions.push(RecommendedAction {
            priority: "P0".into(),
            title: format!("Address {} critical and {} high findings", critical, high),
            detail: "Review the Guard/Lens findings, apply the stated remediation, then re-run `trics analyze .` to confirm the fingerprint is resolved.".into(),
            files: findings
                .iter()
                .filter(|finding| {
                    matches!(finding.severity, Severity::Critical | Severity::High)
                        && finding.status == FindingStatus::Open
                })
                .filter_map(|finding| finding.file_path.clone())
                .take(20)
                .collect(),
        });
    }
    if !atlas.cycles.is_empty() {
        actions.push(RecommendedAction {
            priority: "P1".into(),
            title: "Break dependency cycles".into(),
            detail: format!(
                "{} cycle group(s) were detected. Review the smallest cycle first; extract shared contracts to restore a single dependency direction.",
                atlas.cycles.len()
            ),
            files: atlas
                .cycles
                .iter()
                .flat_map(|cycle| cycle.files.clone())
                .take(20)
                .collect(),
        });
    }
    if !atlas.violations.is_empty() {
        actions.push(RecommendedAction {
            priority: "P1".into(),
            title: "Resolve architecture boundary violations".into(),
            detail: "Either move the dependency behind an allowed contract or update the rule if the boundary is intentionally changing.".into(),
            files: atlas
                .violations
                .iter()
                .map(|violation| violation.source_file.clone())
                .take(20)
                .collect(),
        });
    }
    if let Some(impact) = &atlas.impact {
        if !impact.affected_tests.is_empty() {
            actions.push(RecommendedAction {
                priority: "P1".into(),
                title: "Run affected tests".into(),
                detail: "Atlas resolved these tests as (directly or transitively) related to changed files. Confirm the test command in the repository CI config.".into(),
                files: impact.affected_tests.clone(),
            });
        }
        if !changed.is_empty() && !impact.transitive_dependents.is_empty() {
            actions.push(RecommendedAction {
                priority: "P2".into(),
                title: "Review dependent modules".into(),
                detail: format!(
                    "{} file(s) changed and {} dependent file(s) were resolved. Inspect the impact section before merging.",
                    changed.len(),
                    impact.transitive_dependents.len()
                ),
                files: impact.transitive_dependents.iter().take(20).cloned().collect(),
            });
        }
    }
    if !lens.anomalies.is_empty() {
        actions.push(RecommendedAction {
            priority: "P2".into(),
            title: "Investigate Docker anomalies".into(),
            detail: format!(
                "{} container anomaly signal(s) crossed configured thresholds.",
                lens.anomalies.len()
            ),
            files: Vec::new(),
        });
    }
    if actions.is_empty() {
        actions.push(RecommendedAction {
            priority: "P3".into(),
            title: "No blocking findings in this run".into(),
            detail: "Keep the baseline current and re-run after substantial changes. Absence of findings is not proof of absence of vulnerabilities.".into(),
            files: Vec::new(),
        });
    }
    actions
}
