//! TRICS Guard — security intelligence.
//!
//! Local rules for secrets, code patterns, Docker/Compose, infrastructure as
//! code and dependencies, plus OSV lookups with an explicit availability status.
//! Findings carry severity **and** confidence; evidence is redacted.

pub mod baseline;
pub mod code_rules;
pub mod compose;
pub mod custom;
pub mod deps;
pub mod dockerfile;
pub mod files;
pub mod iac;
pub mod sarif;
pub mod secrets;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use trics_core::config::Config;
use trics_core::errors::TricsResult;
use trics_core::models::{DependencyInventory, Engine, Finding, FindingStatus, Project, Severity};
use trics_integrations::GitRepo;

pub use deps::OsvStatus;

#[derive(Debug, Clone, Default)]
pub struct GuardOptions {
    /// Only staged Git changes.
    pub staged: bool,
    /// Explicit project-relative file list (from Atlas impact or CLI).
    pub changed: Option<Vec<String>>,
    /// Scan the diff of the last few commits for secrets.
    pub history: bool,
    /// Never contact OSV.
    pub offline: bool,
    /// Refresh cached OSV data even if fresh.
    pub update_db: bool,
    pub include_dependencies: bool,
    /// Report-only filter; hooks use this to decide the exit code.
    pub fail_on: Option<Severity>,
}

#[derive(Debug, Clone)]
pub struct GuardReport {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub inventory: DependencyInventory,
    pub osv: OsvStatus,
    pub warnings: Vec<String>,
    pub secrets_found: usize,
    pub code_findings: usize,
    pub docker_findings: usize,
    pub iac_findings: usize,
    pub dependency_findings: usize,
}

impl GuardReport {
    pub fn open_findings(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|finding| finding.status == FindingStatus::Open)
    }

    pub fn highest_open(&self) -> Option<Severity> {
        self.open_findings().map(|finding| finding.severity).max()
    }
}

pub fn scan(
    project: &Project,
    config: &Config,
    options: &GuardOptions,
    git: Option<&GitRepo>,
    cache_dir: &Path,
) -> TricsResult<GuardReport> {
    if !config.guard.enabled {
        return Ok(GuardReport {
            findings: Vec::new(),
            files_scanned: 0,
            inventory: DependencyInventory::empty(),
            osv: OsvStatus::disabled(),
            warnings: vec!["guard.enabled is false; no security scan was performed".to_string()],
            secrets_found: 0,
            code_findings: 0,
            docker_findings: 0,
            iac_findings: 0,
            dependency_findings: 0,
        });
    }
    let root = PathBuf::from(&project.root);
    let scanned = files::collect_files(&root, config, options, git)?;
    let custom_rules = custom::compile(&config.guard.rules)?;
    let mut findings: Vec<Finding> = Vec::new();
    let mut warnings = Vec::new();
    let mut secrets_found = 0;
    let mut code_findings = 0;
    let mut docker_findings = 0;
    let mut iac_findings = 0;

    for file in &scanned {
        let path = &file.relative;
        if config.guard.scan_secrets {
            let found = secrets::scan_file(&project.id, path, &file.content);
            secrets_found += found.len();
            findings.extend(found);
        }
        if config.guard.scan_code {
            let found = code_rules::scan_file(&project.id, path, &file.content);
            code_findings += found.len();
            findings.extend(found);
        }
        if config.guard.scan_docker {
            let lower = path.to_ascii_lowercase();
            let filename = lower.rsplit('/').next().unwrap_or(&lower);
            if filename == "dockerfile"
                || filename.ends_with(".dockerfile")
                || filename.starts_with("dockerfile.")
            {
                let found = dockerfile::scan(&project.id, path, &file.content);
                docker_findings += found.len();
                findings.extend(found);
            }
            if compose::is_compose_file(path) {
                let found = compose::scan(&project.id, path, &file.content);
                docker_findings += found.len();
                findings.extend(found);
            }
        }
        if config.guard.scan_iac {
            let found = iac::scan(&project.id, path, &file.content);
            iac_findings += found.len();
            findings.extend(found);
        }
        if !custom_rules.is_empty() {
            findings.extend(custom::scan(
                &project.id,
                path,
                &file.content,
                &custom_rules,
            ));
        }
    }

    if options.history {
        if let Some(git) = git {
            let commits = git.last_commits(25)?;
            for commit in commits {
                if let Ok(diff) = git.diff_text_for_commit(&commit) {
                    let mut line = 0u32;
                    for raw in diff.lines() {
                        line += 1;
                        if raw.starts_with('+') && !raw.starts_with("+++") {
                            let found = secrets::scan_line(
                                &project.id,
                                &format!("git:{commit}"),
                                raw.trim_start_matches('+'),
                                line,
                            );
                            findings.extend(found);
                        }
                    }
                }
            }
        } else {
            warnings.push("history scan requested but no Git repository was found".to_string());
        }
    }

    let mut inventory = DependencyInventory::empty();
    let mut osv = OsvStatus::disabled();
    let mut dependency_findings = 0;
    if options.include_dependencies && config.guard.scan_dependencies {
        inventory = deps::scan_inventory(&root)?;
        let result = deps::scan_vulnerabilities(
            &project.id,
            &inventory,
            config,
            cache_dir,
            options.offline,
            options.update_db,
        );
        dependency_findings = result.findings.len();
        findings.extend(result.findings);
        osv = result.status;
        warnings.extend(result.warnings);
    }

    // Baseline: explicit fingerprints are suppressed, not deleted.
    let baseline_path = config
        .guard
        .baseline
        .as_ref()
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        })
        .unwrap_or_else(|| root.join(".trics-baseline.json"));
    match baseline::load(&baseline_path) {
        Ok(baseline) if !baseline.is_empty() => {
            for finding in &mut findings {
                finding.fingerprint();
                if baseline.contains(&finding.fingerprint) {
                    finding.status = FindingStatus::Suppressed;
                    finding.suppression_reason =
                        Some(format!("baseline {}", baseline_path.display()));
                }
            }
        }
        Ok(_) => {}
        Err(error) => warnings.push(format!("baseline not applied: {error}")),
    }

    // Deduplicate by fingerprint, preferring the highest confidence copy.
    findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| right.detected_at.cmp(&left.detected_at))
    });
    for finding in &mut findings {
        finding.fingerprint();
    }
    let mut seen = HashSet::new();
    findings.retain(|finding| seen.insert(finding.fingerprint.clone()));

    Ok(GuardReport {
        findings,
        files_scanned: scanned.len(),
        inventory,
        osv,
        warnings,
        secrets_found,
        code_findings,
        docker_findings,
        iac_findings,
        dependency_findings,
    })
}

/// Apply findings to storage and reconcile findings that disappeared.
pub fn persist(
    project_id: &str,
    report: &mut GuardReport,
    store: &dyn trics_core::Store,
) -> TricsResult<usize> {
    let seen: Vec<String> = report
        .findings
        .iter()
        .filter(|finding| finding.status != FindingStatus::Suppressed)
        .map(|finding| finding.fingerprint.clone())
        .collect();
    store.upsert_findings(&report.findings)?;
    store.replace_packages(project_id, &report.inventory.packages)?;
    store.reconcile_findings(project_id, Engine::Guard, &seen)?;
    Ok(report.findings.len())
}
