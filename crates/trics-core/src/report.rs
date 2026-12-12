//! Structured analysis report shared by CLI, TUI, JSON/SARIF exporters and the
//! editor integration.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::{
    ComposeService, ContainerSnapshot, DependencyInventory, DockerAnomaly, Finding, ImageRecord,
    Project, Severity,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub version: String,
    pub project: Project,
    pub generated_at: DateTime<Utc>,
    pub mode: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    pub atlas: AtlasSummary,
    pub lens: LensSummary,
    pub guard: GuardSummary,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub correlations: Vec<Correlation>,
    pub risk: RiskSummary,
    #[serde(default)]
    pub actions: Vec<RecommendedAction>,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default)]
    pub engine_errors: Vec<EngineError>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineError {
    pub engine: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AtlasSummary {
    pub files: usize,
    pub parsed_files: usize,
    pub symbols: usize,
    pub edges: usize,
    pub languages: BTreeMap<String, usize>,
    #[serde(default)]
    pub cycles: Vec<CycleInfo>,
    #[serde(default)]
    pub hotspots: Vec<Hotspot>,
    #[serde(default)]
    pub violations: Vec<ArchitectureViolation>,
    #[serde(default)]
    pub dead_code: Vec<DeadCodeCandidate>,
    #[serde(default)]
    pub parse_issues: Vec<ParseIssue>,
    #[serde(default)]
    pub impact: Option<ImpactSummary>,
    #[serde(default)]
    pub indexing: IndexingReport,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexingReport {
    pub mode: String,
    pub duration_ms: u64,
    pub parsed: usize,
    pub unchanged: usize,
    pub deleted: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycleInfo {
    pub files: Vec<String>,
    pub path: Vec<String>,
    pub severity: Severity,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hotspot {
    pub path: String,
    pub name: Option<String>,
    pub in_degree: usize,
    pub out_degree: usize,
    pub transitive_dependents: usize,
    pub score: f64,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchitectureViolation {
    pub rule: String,
    pub source_file: String,
    pub target_file: String,
    pub line: Option<u32>,
    pub severity: Severity,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadCodeCandidate {
    pub file: String,
    pub symbol: String,
    pub kind: String,
    pub reason: String,
    pub confidence: crate::models::Confidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseIssue {
    pub file: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImpactSummary {
    pub changed_files: Vec<String>,
    pub direct_dependents: Vec<String>,
    pub transitive_dependents: Vec<String>,
    pub affected_tests: Vec<String>,
    pub affected_services: Vec<String>,
    pub boundaries_crossed: Vec<String>,
    pub paths: Vec<Vec<String>>,
    #[serde(default)]
    pub inferred: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LensSummary {
    pub available: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub containers: Vec<ContainerSnapshot>,
    #[serde(default)]
    pub images: Vec<ImageRecord>,
    #[serde(default)]
    pub services: Vec<ComposeService>,
    #[serde(default)]
    pub anomalies: Vec<DockerAnomaly>,
    #[serde(default)]
    pub compose_files: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuardSummary {
    pub files_scanned: usize,
    pub secrets_found: usize,
    pub code_findings: usize,
    pub docker_findings: usize,
    pub iac_findings: usize,
    pub dependency_inventory: DependencyInventory,
    pub osv_available: bool,
    #[serde(default)]
    pub osv_message: String,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub scan_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Correlation {
    pub kind: String,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub finding_ids: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RiskSummary {
    pub components: Vec<RiskComponent>,
    /// Transparent composite index (0-100). Not a scientific security score.
    #[serde(default)]
    pub composite_index: Option<f64>,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub informational: usize,
    #[serde(default)]
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskComponent {
    pub name: String,
    pub raw: f64,
    pub weight: f64,
    pub contribution: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecommendedAction {
    pub priority: String,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub files: Vec<String>,
}

impl Report {
    pub fn count_by_severity(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for finding in &self.findings {
            if finding.status != crate::models::FindingStatus::Open {
                continue;
            }
            *counts
                .entry(finding.severity.as_str().to_string())
                .or_insert(0) += 1;
        }
        counts
    }
}
