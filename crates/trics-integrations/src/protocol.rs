//! Stable editor integration protocol. The VS Code extension shells out to the
//! CLI with `--format json` and maps this structure to diagnostics.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditorDiagnostic {
    pub fingerprint: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub severity: String,
    pub engine: String,
    pub rule_id: String,
    pub message: String,
    pub evidence: String,
    pub remediation: String,
    pub suppressed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditorAnalysis {
    pub protocol_version: u32,
    pub project: String,
    pub root: String,
    pub generated_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub diagnostics: Vec<EditorDiagnostic>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub summary: String,
}

impl EditorAnalysis {
    pub const VERSION: u32 = 1;
}
