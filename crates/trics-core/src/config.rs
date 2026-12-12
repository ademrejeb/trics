//! Configuration model and merge/validation rules.
//!
//! Global configuration lives in the TRICS config directory; a project may add
//! `.trics.toml` at its root. Project values override globals; unknown keys are
//! rejected so typos never silently disable a check.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::errors::{TricsError, TricsResult};
use crate::models::Severity;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub project: ProjectMeta,
    pub general: GeneralConfig,
    pub atlas: AtlasConfig,
    pub lens: LensConfig,
    pub guard: GuardConfig,
    pub analysis: AnalysisConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectMeta {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    pub default_format: String,
    pub color: bool,
    pub log_level: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            default_format: "human".to_string(),
            color: true,
            log_level: "info".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AtlasConfig {
    pub enabled: bool,
    pub exclude: Vec<String>,
    pub max_file_size_bytes: u64,
    pub follow_symlinks: bool,
    pub architecture: ArchitectureConfig,
}

impl Default for AtlasConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            exclude: Vec::new(),
            max_file_size_bytes: 2 * 1024 * 1024,
            follow_symlinks: false,
            architecture: ArchitectureConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArchitectureConfig {
    pub enabled: bool,
    pub rules: Vec<ArchitectureRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArchitectureRule {
    pub name: String,
    pub description: String,
    pub source: String,
    pub forbidden: Vec<String>,
    pub severity: Severity,
    pub reason: Option<String>,
}

impl Default for ArchitectureRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            description: String::new(),
            source: String::new(),
            forbidden: Vec::new(),
            severity: Severity::Medium,
            reason: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LensConfig {
    pub enabled: bool,
    pub docker_context: Option<String>,
    pub metrics_interval_seconds: u64,
    pub include_stopped: bool,
    pub retention_samples: u32,
    pub cpu_high_percent: f64,
    pub memory_high_percent: f64,
    pub restart_threshold: u32,
}

impl Default for LensConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            docker_context: None,
            metrics_interval_seconds: 3,
            include_stopped: true,
            retention_samples: 500,
            cpu_high_percent: 85.0,
            memory_high_percent: 85.0,
            restart_threshold: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuardConfig {
    pub enabled: bool,
    pub scan_secrets: bool,
    pub scan_dependencies: bool,
    pub scan_code: bool,
    pub scan_docker: bool,
    pub scan_iac: bool,
    pub scan_history: bool,
    pub exclude: Vec<String>,
    pub baseline: Option<String>,
    pub fail_on: Severity,
    pub osv: OsvConfig,
    pub rules: Vec<CustomRule>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_secrets: true,
            scan_dependencies: true,
            scan_code: true,
            scan_docker: true,
            scan_iac: true,
            scan_history: false,
            exclude: Vec::new(),
            baseline: None,
            fail_on: Severity::High,
            osv: OsvConfig::default(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OsvConfig {
    pub enabled: bool,
    pub offline: bool,
    pub cache_ttl_hours: u64,
    pub endpoint: String,
    pub timeout_seconds: u64,
}

impl Default for OsvConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            offline: false,
            cache_ttl_hours: 24,
            endpoint: "https://api.osv.dev/v1/querybatch".to_string(),
            timeout_seconds: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub confidence: Option<crate::models::Confidence>,
    pub pattern: String,
    pub file_patterns: Vec<String>,
    pub exclude: Vec<String>,
    pub message: String,
    pub remediation: String,
    pub enabled: bool,
}

impl Default for CustomRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            severity: Severity::Medium,
            confidence: None,
            pattern: String::new(),
            file_patterns: Vec::new(),
            exclude: Vec::new(),
            message: String::new(),
            remediation: String::new(),
            // A rule that a user writes is intended to run unless explicitly disabled.
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnalysisConfig {
    pub correlate_engines: bool,
    pub scan_on_git_change: bool,
    pub watch_debounce_ms: u64,
    pub changed_only_by_default: bool,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            correlate_engines: true,
            scan_on_git_change: false,
            watch_debounce_ms: 750,
            changed_only_by_default: false,
        }
    }
}

impl Config {
    pub fn load_file(path: &Path) -> TricsResult<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&text)
            .map_err(|error| TricsError::Config(format!("{}: {error}", path.display())))?;
        config.validate()?;
        Ok(config)
    }

    /// Deep-merge a project file over a base configuration.
    pub fn merged(base: &Config, overlay_text: &str, path: &Path) -> TricsResult<Self> {
        let base_value =
            toml::Value::try_from(base).map_err(|error| TricsError::Config(error.to_string()))?;
        let overlay_value: toml::Value = toml::from_str(overlay_text)
            .map_err(|error| TricsError::Config(format!("{}: {error}", path.display())))?;
        let merged = merge_values(base_value, overlay_value);
        let config: Config = merged
            .try_into()
            .map_err(|error| TricsError::Config(format!("{}: {error}", path.display())))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> TricsResult<()> {
        let mut problems = Vec::new();
        if !(1..=60).contains(&self.lens.metrics_interval_seconds) {
            problems.push("lens.metrics_interval_seconds must be between 1 and 60".to_string());
        }
        if !(1.0..=100.0).contains(&self.lens.cpu_high_percent) {
            problems.push("lens.cpu_high_percent must be between 1 and 100".to_string());
        }
        if !(1.0..=100.0).contains(&self.lens.memory_high_percent) {
            problems.push("lens.memory_high_percent must be between 1 and 100".to_string());
        }
        if self.lens.retention_samples < 10 {
            problems.push("lens.retention_samples must be at least 10".to_string());
        }
        if self.atlas.max_file_size_bytes == 0 {
            problems.push("atlas.max_file_size_bytes must be positive".to_string());
        }
        if !matches!(
            self.general.default_format.as_str(),
            "human" | "json" | "sarif" | "markdown" | "html" | "mermaid" | "dot"
        ) {
            problems.push(
                "general.default_format must be human, json, sarif, markdown, html, mermaid or dot"
                    .to_string(),
            );
        }
        if self.guard.osv.timeout_seconds == 0 {
            problems.push("guard.osv.timeout_seconds must be positive".to_string());
        }
        for rule in &self.atlas.architecture.rules {
            if rule.name.trim().is_empty() {
                problems.push("architecture rule has an empty name".to_string());
            }
            if rule.source.trim().is_empty() || rule.forbidden.is_empty() {
                problems.push(format!(
                    "architecture rule `{}` needs source and forbidden patterns",
                    rule.name
                ));
            }
            for pattern in std::iter::once(&rule.source).chain(rule.forbidden.iter()) {
                if let Err(error) = globset::Glob::new(pattern) {
                    problems.push(format!(
                        "architecture rule `{}`: invalid pattern `{pattern}`: {error}",
                        rule.name
                    ));
                }
            }
        }
        for rule in &self.guard.rules {
            if rule.id.trim().is_empty() || rule.name.trim().is_empty() {
                problems.push("custom guard rule needs id and name".to_string());
            }
            if regex::Regex::new(&rule.pattern).is_err() {
                problems.push(format!(
                    "custom guard rule `{}`: invalid regex pattern",
                    rule.id
                ));
            }
            if rule.file_patterns.is_empty() {
                problems.push(format!(
                    "custom guard rule `{}`: file_patterns cannot be empty",
                    rule.id
                ));
            }
            for pattern in &rule.file_patterns {
                if let Err(error) = globset::Glob::new(pattern) {
                    problems.push(format!(
                        "custom guard rule `{}`: invalid file pattern `{pattern}`: {error}",
                        rule.id
                    ));
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(TricsError::Config(problems.join("; ")))
        }
    }

    pub fn to_toml(&self) -> TricsResult<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

fn merge_values(base: toml::Value, overlay: toml::Value) -> toml::Value {
    match (base, overlay) {
        (toml::Value::Table(mut base), toml::Value::Table(overlay)) => {
            for (key, value) in overlay {
                if let Some(existing) = base.remove(&key) {
                    base.insert(key, merge_values(existing, value));
                } else {
                    base.insert(key, value);
                }
            }
            toml::Value::Table(base)
        }
        (_, overlay) => overlay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn project_overrides_global_scalars() {
        let mut base = Config::default();
        base.lens.metrics_interval_seconds = 5;
        base.guard.scan_secrets = true;
        let text = r#"
[lens]
metrics_interval_seconds = 12
[guard]
scan_secrets = false
"#;
        let merged = Config::merged(&base, text, Path::new(".trics.toml")).unwrap();
        assert_eq!(merged.lens.metrics_interval_seconds, 12);
        assert!(!merged.guard.scan_secrets);
        assert_eq!(merged.guard.fail_on, Severity::High);
    }

    #[test]
    fn invalid_regex_is_rejected() {
        let mut config = Config::default();
        config.guard.rules.push(CustomRule {
            id: "X1".into(),
            name: "bad".into(),
            pattern: "(unclosed".into(),
            file_patterns: vec!["**/*.rs".into()],
            ..CustomRule::default()
        });
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_written_custom_rule_is_enabled_unless_explicitly_disabled() {
        let rule: CustomRule = toml::from_str(
            "id = \"X\"\nname = \"n\"\npattern = \"x\"\nfile_patterns = [\"**/*.rs\"]\n",
        )
        .unwrap();
        assert!(rule.enabled);
        let disabled: CustomRule = toml::from_str(
            "id = \"X\"\nname = \"n\"\npattern = \"x\"\nfile_patterns = [\"**/*.rs\"]\nenabled = false\n",
        )
        .unwrap();
        assert!(!disabled.enabled);
    }

    #[test]
    fn unknown_keys_are_errors() {
        let text = "[lens]\nnot_a_key = 1\n";
        assert!(toml::from_str::<Config>(text).is_err());
    }
}
