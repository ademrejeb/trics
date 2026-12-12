//! Persistence contract. Implemented by `trics-storage`; engines depend on this
//! trait only, so they stay independently usable and testable.

use std::path::Path;

use chrono::{DateTime, Utc};

use crate::errors::TricsResult;
use crate::models::{
    AnalysisRun, ComposeService, ContainerSnapshot, DependencyPackage, Engine, FileAnalysis,
    FileRecord, Finding, FindingStatus, FindingSuppression, GraphEdge, ImageRecord, MetricSample,
    Project, ScanRun, Severity, Symbol,
};

#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    pub engine: Option<Engine>,
    pub severity: Option<Severity>,
    pub status: Option<FindingStatus>,
    pub file: Option<String>,
    pub rule: Option<String>,
    pub limit: Option<usize>,
}

pub trait Store: Send + Sync {
    fn path(&self) -> String;

    // ---- projects -------------------------------------------------------
    fn insert_project(&self, project: &Project) -> TricsResult<()>;
    fn update_project(&self, project: &Project) -> TricsResult<()>;
    fn find_project_by_root(&self, root: &str) -> TricsResult<Option<Project>>;
    fn get_project(&self, id: &str) -> TricsResult<Option<Project>>;
    fn list_projects(&self) -> TricsResult<Vec<Project>>;
    fn delete_project(&self, id: &str) -> TricsResult<()>;

    // ---- files and parse output ----------------------------------------
    fn upsert_file(&self, file: &FileRecord) -> TricsResult<()>;
    fn delete_file(&self, project_id: &str, path: &str) -> TricsResult<()>;
    fn list_files(&self, project_id: &str) -> TricsResult<Vec<FileRecord>>;
    fn replace_file_analysis(&self, analysis: &FileAnalysis) -> TricsResult<()>;
    fn delete_file_analysis(&self, project_id: &str, path: &str) -> TricsResult<()>;
    fn list_file_analyses(&self, project_id: &str) -> TricsResult<Vec<FileAnalysis>>;
    fn replace_file_symbols(
        &self,
        project_id: &str,
        path: &str,
        symbols: &[Symbol],
    ) -> TricsResult<()>;
    fn list_symbols(&self, project_id: &str) -> TricsResult<Vec<Symbol>>;
    /// SQL-side candidate filtering for code search. Each token is matched
    /// against name/path/signature; callers re-rank the returned candidates.
    fn search_symbols(
        &self,
        project_id: &str,
        tokens: &[String],
        limit: usize,
    ) -> TricsResult<Vec<Symbol>>;
    /// SQL-side candidate filtering for file-path search.
    fn search_files(
        &self,
        project_id: &str,
        tokens: &[String],
        limit: usize,
    ) -> TricsResult<Vec<FileRecord>>;
    fn replace_edges(&self, project_id: &str, edges: &[GraphEdge]) -> TricsResult<()>;
    fn list_edges(&self, project_id: &str) -> TricsResult<Vec<GraphEdge>>;

    // ---- findings -------------------------------------------------------
    fn upsert_findings(&self, findings: &[Finding]) -> TricsResult<usize>;
    fn list_findings(&self, project_id: &str, filter: &FindingFilter) -> TricsResult<Vec<Finding>>;
    fn get_finding(&self, id: &str) -> TricsResult<Option<Finding>>;
    fn update_finding_status(&self, id: &str, status: FindingStatus) -> TricsResult<()>;
    fn reconcile_findings(
        &self,
        project_id: &str,
        engine: Engine,
        seen_fingerprints: &[String],
    ) -> TricsResult<usize>;
    fn add_suppression(&self, suppression: &FindingSuppression) -> TricsResult<()>;
    fn list_suppressions(&self, project_id: &str) -> TricsResult<Vec<FindingSuppression>>;
    fn remove_suppression(&self, project_id: &str, fingerprint: &str) -> TricsResult<()>;

    // ---- dependency inventory ------------------------------------------
    fn replace_packages(&self, project_id: &str, packages: &[DependencyPackage])
        -> TricsResult<()>;
    fn list_packages(&self, project_id: &str) -> TricsResult<Vec<DependencyPackage>>;

    // ---- scans and analyses --------------------------------------------
    fn insert_scan(&self, scan: &ScanRun) -> TricsResult<()>;
    fn update_scan(&self, scan: &ScanRun) -> TricsResult<()>;
    fn list_scans(&self, project_id: &str, limit: usize) -> TricsResult<Vec<ScanRun>>;
    fn insert_analysis(&self, run: &AnalysisRun) -> TricsResult<()>;
    fn update_analysis(&self, run: &AnalysisRun) -> TricsResult<()>;
    fn get_analysis(&self, id: &str) -> TricsResult<Option<AnalysisRun>>;
    fn list_analyses(&self, project_id: &str, limit: usize) -> TricsResult<Vec<AnalysisRun>>;

    // ---- Docker observations -------------------------------------------
    fn replace_containers(
        &self,
        project_id: &str,
        containers: &[ContainerSnapshot],
    ) -> TricsResult<()>;
    fn list_containers(&self, project_id: &str) -> TricsResult<Vec<ContainerSnapshot>>;
    fn replace_images(&self, project_id: &str, images: &[ImageRecord]) -> TricsResult<()>;
    fn list_images(&self, project_id: &str) -> TricsResult<Vec<ImageRecord>>;
    fn replace_compose_services(
        &self,
        project_id: &str,
        services: &[ComposeService],
    ) -> TricsResult<()>;
    fn list_compose_services(&self, project_id: &str) -> TricsResult<Vec<ComposeService>>;
    fn insert_metric_samples(&self, samples: &[MetricSample]) -> TricsResult<()>;
    fn list_metric_samples(
        &self,
        project_id: &str,
        container_id: &str,
        limit: usize,
    ) -> TricsResult<Vec<MetricSample>>;
    fn prune_metric_samples(&self, project_id: &str, keep_per_container: u32)
        -> TricsResult<usize>;

    // ---- settings and maintenance --------------------------------------
    fn get_setting(&self, key: &str) -> TricsResult<Option<String>>;
    fn set_setting(&self, key: &str, value: &str) -> TricsResult<()>;
    fn backup_to(&self, path: &Path) -> TricsResult<()>;
    fn integrity_check(&self) -> TricsResult<Vec<String>>;
    fn optimize(&self) -> TricsResult<()>;
    fn last_indexed_at(&self, project_id: &str) -> TricsResult<Option<DateTime<Utc>>>;

    /// The process-level path is the only filesystem-specific method; engines
    /// use it to verify that a project still exists.
    fn database_exists(&self, path: &Path) -> bool;
}
