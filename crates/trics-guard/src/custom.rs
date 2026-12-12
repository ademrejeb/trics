//! Validated, non-executable custom rules.

use std::collections::HashSet;

use globset::{Glob, GlobMatcher};
use regex::Regex;
use trics_core::config::CustomRule;
use trics_core::errors::{TricsError, TricsResult};
use trics_core::models::{Confidence, Engine, Finding};

use crate::secrets::redact_line;

pub struct CompiledRule {
    pub definition: CustomRule,
    regex: Regex,
    include: Vec<GlobMatcher>,
    exclude: Vec<GlobMatcher>,
}

pub fn compile(rules: &[CustomRule]) -> TricsResult<Vec<CompiledRule>> {
    let mut ids = HashSet::new();
    let mut compiled = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if rule.id.trim().is_empty() || rule.name.trim().is_empty() {
            return Err(TricsError::Config("custom rule needs id and name".into()));
        }
        if !ids.insert(rule.id.clone()) {
            return Err(TricsError::Config(format!(
                "duplicate custom rule id `{}`",
                rule.id
            )));
        }
        let regex = Regex::new(&rule.pattern)
            .map_err(|error| TricsError::Config(format!("custom rule `{}`: {error}", rule.id)))?;
        let mut include = Vec::new();
        for pattern in &rule.file_patterns {
            include.push(
                Glob::new(pattern)
                    .map_err(|error| TricsError::Config(error.to_string()))?
                    .compile_matcher(),
            );
        }
        if include.is_empty() {
            return Err(TricsError::Config(format!(
                "custom rule `{}`: file_patterns cannot be empty",
                rule.id
            )));
        }
        let mut exclude = Vec::new();
        for pattern in &rule.exclude {
            exclude.push(
                Glob::new(pattern)
                    .map_err(|error| TricsError::Config(error.to_string()))?
                    .compile_matcher(),
            );
        }
        compiled.push(CompiledRule {
            definition: rule.clone(),
            regex,
            include,
            exclude,
        });
    }
    Ok(compiled)
}

pub fn scan(project_id: &str, path: &str, content: &str, rules: &[CompiledRule]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules {
        if !rule.include.iter().any(|matcher| matcher.is_match(path))
            || rule.exclude.iter().any(|matcher| matcher.is_match(path))
        {
            continue;
        }
        for (index, line) in content.lines().enumerate() {
            if !rule.regex.is_match(line) {
                continue;
            }
            let mut finding = Finding::new(
                project_id,
                Engine::Guard,
                rule.definition.id.clone(),
                rule.definition.name.clone(),
                rule.definition.severity,
                rule.definition.confidence.unwrap_or(Confidence::Medium),
            )
            .with_location(path, index as u32 + 1)
            .with_evidence(redact_line(line))
            .with_remediation(rule.definition.remediation.clone());
            finding.description = if rule.definition.message.is_empty() {
                format!("Custom rule {} matched.", rule.definition.id)
            } else {
                rule.definition.message.clone()
            };
            finding.references = vec!["custom rule from .trics.toml".to_string()];
            finding.fingerprint();
            findings.push(finding);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::Severity;

    fn rule() -> CustomRule {
        CustomRule {
            id: "TRICS001".into(),
            name: "Internal token".into(),
            severity: Severity::Critical,
            confidence: Some(Confidence::High),
            pattern: r#"INTERNAL_TOKEN\s*=\s*["'][^"']+["']"#.into(),
            file_patterns: vec!["**/*.py".into()],
            exclude: vec!["tests/**".into()],
            message: "Hardcoded internal token".into(),
            remediation: "Use the secret store.".into(),
            enabled: true,
        }
    }

    #[test]
    fn custom_rule_matches_only_included_files() {
        let rules = compile(&[rule()]).unwrap();
        let findings = scan("p", "app/main.py", "INTERNAL_TOKEN = \"abc\"\n", &rules);
        assert_eq!(findings.len(), 1);
        assert!(scan("p", "README.md", "INTERNAL_TOKEN = \"abc\"\n", &rules).is_empty());
        assert!(scan(
            "p",
            "tests/test_app.py",
            "INTERNAL_TOKEN = \"abc\"\n",
            &rules
        )
        .is_empty());
    }

    #[test]
    fn invalid_regex_is_rejected() {
        let mut broken = rule();
        broken.pattern = "(unclosed".into();
        assert!(compile(&[broken]).is_err());
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        assert!(compile(&[rule(), rule()]).is_err());
    }
}
