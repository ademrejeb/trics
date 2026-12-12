//! Core domain types shared by engines, storage, CLI and TUI.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{TricsError, TricsResult};

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

pub fn now() -> DateTime<Utc> {
    Utc::now()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Atlas,
    Lens,
    Guard,
    Engine,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Atlas => "atlas",
            Engine::Lens => "lens",
            Engine::Guard => "guard",
            Engine::Engine => "engine",
        }
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Engine {
    type Err = TricsError;

    fn from_str(value: &str) -> TricsResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "atlas" => Ok(Engine::Atlas),
            "lens" => Ok(Engine::Lens),
            "guard" => Ok(Engine::Guard),
            "engine" | "analysis" => Ok(Engine::Engine),
            other => Err(TricsError::invalid(format!("unknown engine `{other}`"))),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Informational,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Informational,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Informational => "informational",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse_lenient(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" | "moderate" | "med" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "informational" | "info" | "none" => Some(Severity::Informational),
            _ => None,
        }
    }

    pub fn weight(self) -> f64 {
        match self {
            Severity::Critical => 10.0,
            Severity::High => 6.0,
            Severity::Medium => 3.0,
            Severity::Low => 1.0,
            Severity::Informational => 0.0,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = TricsError;

    fn from_str(value: &str) -> TricsResult<Self> {
        Severity::parse_lenient(value).ok_or_else(|| {
            TricsError::invalid(format!(
                "unknown severity `{value}` (critical, high, medium, low, informational)"
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Confidence {
    type Err = TricsError;

    fn from_str(value: &str) -> TricsResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "high" => Ok(Confidence::High),
            "medium" | "moderate" => Ok(Confidence::Medium),
            "low" => Ok(Confidence::Low),
            other => Err(TricsError::invalid(format!("unknown confidence `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelationConfidence {
    Resolved,
    Probable,
    Unresolved,
}

impl RelationConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            RelationConfidence::Resolved => "resolved",
            RelationConfidence::Probable => "probable",
            RelationConfidence::Unresolved => "unresolved",
        }
    }
}

impl fmt::Display for RelationConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Java,
    Go,
    C,
    Cpp,
    CSharp,
    Php,
    Html,
    Css,
    Other,
}

impl Language {
    pub const ALL: [Language; 13] = [
        Language::Rust,
        Language::TypeScript,
        Language::Tsx,
        Language::JavaScript,
        Language::Python,
        Language::Java,
        Language::Go,
        Language::C,
        Language::Cpp,
        Language::CSharp,
        Language::Php,
        Language::Html,
        Language::Css,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::TypeScript => "typescript",
            Language::Tsx => "tsx",
            Language::JavaScript => "javascript",
            Language::Python => "python",
            Language::Java => "java",
            Language::Go => "go",
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::CSharp => "csharp",
            Language::Php => "php",
            Language::Html => "html",
            Language::Css => "css",
            Language::Other => "other",
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Some(Language::Rust),
            "ts" | "mts" | "cts" => Some(Language::TypeScript),
            "tsx" => Some(Language::Tsx),
            "js" | "mjs" | "cjs" | "jsx" => Some(Language::JavaScript),
            "py" | "pyi" => Some(Language::Python),
            "java" => Some(Language::Java),
            "go" => Some(Language::Go),
            "c" | "h" => Some(Language::C),
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Language::Cpp),
            "cs" => Some(Language::CSharp),
            "php" => Some(Language::Php),
            "html" | "htm" => Some(Language::Html),
            "css" | "scss" => Some(Language::Css),
            _ => None,
        }
    }

    pub fn family(self) -> &'static str {
        match self {
            Language::TypeScript | Language::Tsx | Language::JavaScript => "javascript",
            Language::C | Language::Cpp => "c-family",
            other => other.as_str(),
        }
    }

    pub fn is_markup(self) -> bool {
        matches!(self, Language::Html | Language::Css)
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Language {
    type Err = TricsError;

    fn from_str(value: &str) -> TricsResult<Self> {
        Language::ALL
            .into_iter()
            .find(|language| language.as_str() == value.trim().to_ascii_lowercase())
            .ok_or_else(|| TricsError::invalid(format!("unknown language `{value}`")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Module,
    Class,
    Interface,
    Struct,
    Trait,
    Enum,
    Function,
    Method,
    Variable,
    Test,
    EntryPoint,
    Other,
}

impl SymbolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SymbolKind::Module => "module",
            SymbolKind::Class => "class",
            SymbolKind::Interface => "interface",
            SymbolKind::Struct => "struct",
            SymbolKind::Trait => "trait",
            SymbolKind::Enum => "enum",
            SymbolKind::Function => "function",
            SymbolKind::Method => "method",
            SymbolKind::Variable => "variable",
            SymbolKind::Test => "test",
            SymbolKind::EntryPoint => "entry_point",
            SymbolKind::Other => "other",
        }
    }
}

impl fmt::Display for SymbolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SymbolKind {
    type Err = TricsError;

    fn from_str(value: &str) -> TricsResult<Self> {
        Ok(match value.trim().to_ascii_lowercase().as_str() {
            "module" => SymbolKind::Module,
            "class" => SymbolKind::Class,
            "interface" => SymbolKind::Interface,
            "struct" => SymbolKind::Struct,
            "trait" => SymbolKind::Trait,
            "enum" => SymbolKind::Enum,
            "function" => SymbolKind::Function,
            "method" => SymbolKind::Method,
            "variable" | "const" => SymbolKind::Variable,
            "test" => SymbolKind::Test,
            "entry_point" => SymbolKind::EntryPoint,
            _ => SymbolKind::Other,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Import,
    Call,
    Inherit,
    Implement,
    Reference,
    Include,
    Test,
    Contains,
}

impl EdgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeKind::Import => "import",
            EdgeKind::Call => "call",
            EdgeKind::Inherit => "inherit",
            EdgeKind::Implement => "implement",
            EdgeKind::Reference => "reference",
            EdgeKind::Include => "include",
            EdgeKind::Test => "test",
            EdgeKind::Contains => "contains",
        }
    }
}

impl FromStr for EdgeKind {
    type Err = TricsError;

    fn from_str(value: &str) -> TricsResult<Self> {
        Ok(match value.trim().to_ascii_lowercase().as_str() {
            "import" => EdgeKind::Import,
            "call" => EdgeKind::Call,
            "inherit" => EdgeKind::Inherit,
            "implement" => EdgeKind::Implement,
            "reference" => EdgeKind::Reference,
            "include" => EdgeKind::Include,
            "test" => EdgeKind::Test,
            "contains" => EdgeKind::Contains,
            other => return Err(TricsError::invalid(format!("unknown edge kind `{other}`"))),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    Public,
    Protected,
    Private,
    Unknown,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Visibility::Public => "public",
            Visibility::Protected => "protected",
            Visibility::Private => "private",
            Visibility::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingStatus {
    #[default]
    Open,
    Resolved,
    Suppressed,
}

impl FindingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingStatus::Open => "open",
            FindingStatus::Resolved => "resolved",
            FindingStatus::Suppressed => "suppressed",
        }
    }
}

impl FromStr for FindingStatus {
    type Err = TricsError;

    fn from_str(value: &str) -> TricsResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(FindingStatus::Open),
            "resolved" | "fixed" => Ok(FindingStatus::Resolved),
            "suppressed" | "ignored" => Ok(FindingStatus::Suppressed),
            other => Err(TricsError::invalid(format!(
                "unknown finding status `{other}`"
            ))),
        }
    }
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub root: String,
    #[serde(default)]
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub last_indexed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_analysis_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub project_id: String,
    pub path: String,
    pub language: Language,
    pub hash: String,
    pub size: u64,
    pub lines: u64,
    pub modified_at: DateTime<Utc>,
    pub indexed_at: DateTime<Utc>,
    #[serde(default)]
    pub parse_errors: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Symbol {
    pub id: String,
    pub project_id: String,
    pub file_path: String,
    pub name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    #[serde(default)]
    pub signature: String,
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub is_test: bool,
    #[serde(default)]
    pub exported: bool,
}

impl Symbol {
    pub fn qualified_name(&self) -> String {
        match &self.parent {
            Some(parent) if !parent.is_empty() => format!("{parent}.{}", self.name),
            _ => self.name.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub project_id: String,
    pub from_path: String,
    pub to_path: String,
    pub kind: EdgeKind,
    pub confidence: RelationConfidence,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub project_id: String,
    pub engine: Engine,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: Confidence,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub column: Option<u32>,
    #[serde(default)]
    pub end_line: Option<u32>,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub references: Vec<String>,
    pub detected_at: DateTime<Utc>,
    #[serde(default)]
    pub status: FindingStatus,
    #[serde(default)]
    pub suppression_reason: Option<String>,
    pub fingerprint: String,
    /// Evidence-based association such as a Compose service or container name.
    #[serde(default)]
    pub scope: Option<String>,
}

impl Finding {
    pub fn new(
        project_id: impl Into<String>,
        engine: Engine,
        rule_id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        confidence: Confidence,
    ) -> Self {
        let project_id = project_id.into();
        let rule_id = rule_id.into();
        let title = title.into();
        Self {
            id: new_id(),
            project_id,
            engine,
            rule_id,
            title,
            description: String::new(),
            severity,
            confidence,
            file_path: None,
            line: None,
            column: None,
            end_line: None,
            evidence: String::new(),
            remediation: String::new(),
            references: Vec::new(),
            detected_at: now(),
            status: FindingStatus::Open,
            suppression_reason: None,
            fingerprint: String::new(),
            scope: None,
        }
    }

    pub fn with_location(mut self, path: impl Into<String>, line: u32) -> Self {
        self.file_path = Some(path.into());
        self.line = Some(line);
        self
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = evidence.into();
        self
    }

    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = remediation.into();
        self
    }

    pub fn fingerprint(&mut self) -> &str {
        if self.fingerprint.is_empty() {
            use sha2::Digest;
            let mut hasher = sha2::Sha256::new();
            hasher.update(self.engine.as_str().as_bytes());
            hasher.update(b"|");
            hasher.update(self.rule_id.as_bytes());
            hasher.update(b"|");
            hasher.update(self.file_path.as_deref().unwrap_or("").as_bytes());
            hasher.update(b"|");
            hasher.update(self.scope.as_deref().unwrap_or("").as_bytes());
            hasher.update(b"|");
            hasher.update(self.evidence.trim().as_bytes());
            self.fingerprint = hex::encode(hasher.finalize());
        }
        &self.fingerprint
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingSuppression {
    pub project_id: String,
    pub fingerprint: String,
    pub rule_id: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComposeService {
    pub name: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub environment: Vec<String>,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub healthcheck: bool,
    #[serde(default)]
    pub restart: Option<String>,
    #[serde(default)]
    pub compose_file: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainerSnapshot {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub compose_project: Option<String>,
    #[serde(default)]
    pub compose_service: Option<String>,
    #[serde(default)]
    pub cpu_percent: f64,
    #[serde(default)]
    pub memory_used: u64,
    #[serde(default)]
    pub memory_limit: u64,
    #[serde(default)]
    pub memory_percent: f64,
    #[serde(default)]
    pub network_rx: u64,
    #[serde(default)]
    pub network_tx: u64,
    #[serde(default)]
    pub block_read: u64,
    #[serde(default)]
    pub block_write: u64,
    #[serde(default)]
    pub pids: u64,
    #[serde(default)]
    pub restarts: u64,
    #[serde(default)]
    pub uptime_seconds: u64,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub host_network: bool,
    #[serde(default)]
    pub docker_socket_mount: bool,
    #[serde(default)]
    pub mounts: Vec<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub health: Option<String>,
    #[serde(default)]
    pub sampled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageLayer {
    pub index: u32,
    #[serde(default)]
    pub id: String,
    pub size: u64,
    #[serde(default)]
    pub created_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageRecord {
    pub id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub size: u64,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub layers: Vec<ImageLayer>,
    #[serde(default)]
    pub base_image: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSample {
    pub project_id: String,
    pub container_id: String,
    pub sampled_at: DateTime<Utc>,
    pub cpu_percent: f64,
    pub memory_used: u64,
    pub memory_limit: u64,
    pub network_rx: u64,
    pub network_tx: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockerAnomaly {
    pub container: String,
    pub kind: String,
    pub detail: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyPackage {
    pub project_id: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub direct: bool,
    pub source_file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRun {
    pub id: String,
    pub project_id: String,
    pub engine: Engine,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    pub status: String,
    #[serde(default)]
    pub finding_count: usize,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisRun {
    pub id: String,
    pub project_id: String,
    pub mode: String,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    pub status: String,
    #[serde(default)]
    pub summary: serde_json::Value,
}

/// Parsed package manifest, independent of the format on disk.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DependencyInventory {
    pub packages: Vec<DependencyPackage>,
    pub lockfiles: Vec<String>,
    pub warnings: Vec<String>,
}

impl DependencyInventory {
    pub fn empty() -> Self {
        Self {
            packages: Vec::new(),
            lockfiles: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRef {
    pub spec: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallRef {
    #[serde(default)]
    pub caller: Option<String>,
    pub callee: String,
    pub line: u32,
}

/// Persisted parse output for one file. Graph resolution uses these records for
/// unchanged files without reparsing them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAnalysis {
    pub project_id: String,
    pub path: String,
    pub language: Language,
    #[serde(default)]
    pub imports: Vec<ImportRef>,
    #[serde(default)]
    pub calls: Vec<CallRef>,
    #[serde(default)]
    pub inheritance: Vec<String>,
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}
