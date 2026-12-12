//! SARIF 2.1.0 export for CI and code scanning integrations.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use trics_core::models::{Finding, FindingStatus, Severity};

pub fn to_sarif(findings: &[Finding], tool_version: &str) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    for finding in findings {
        rules.entry(finding.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": { "text": finding.title },
                "fullDescription": { "text": finding.description },
                "help": { "text": finding.remediation },
                "defaultConfiguration": { "level": level(finding.severity) },
                "properties": { "engine": finding.engine.as_str(), "confidence": finding.confidence.as_str() },
            })
        });
    }
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let mut result = json!({
                "ruleId": finding.rule_id,
                "level": level(finding.severity),
                "message": {
                    "text": if finding.description.is_empty() { finding.title.clone() } else { finding.description.clone() },
                },
                "partialFingerprints": { "tricsFingerprint": finding.fingerprint },
                "properties": {
                    "severity": finding.severity.as_str(),
                    "confidence": finding.confidence.as_str(),
                    "engine": finding.engine.as_str(),
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                },
            });
            if let Some(path) = &finding.file_path {
                let start_line = finding.line.unwrap_or(1).max(1);
                result["locations"] = json!([{
                    "physicalLocation": {
                        "artifactLocation": { "uri": path },
                        "region": {
                            "startLine": start_line,
                            "startColumn": finding.column.unwrap_or(1).max(1),
                            "endLine": finding.end_line.unwrap_or(start_line),
                        }
                    }
                }]);
            }
            if finding.status == FindingStatus::Suppressed {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "justification": finding.suppression_reason.clone().unwrap_or_else(|| "suppressed by baseline".to_string()),
                }]);
            }
            result
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TRICS Guard",
                    "informationUri": "https://github.com/nybotaws/trics",
                    "version": tool_version,
                    "rules": rules.into_values().collect::<Vec<_>>(),
                }
            },
            "results": results,
        }]
    })
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Informational => "note",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{Confidence, Engine};

    #[test]
    fn sarif_has_rules_and_locations() {
        let mut finding = Finding::new(
            "p",
            Engine::Guard,
            "GUARD-TEST",
            "Test rule",
            Severity::High,
            Confidence::High,
        )
        .with_location("src/app.py", 12)
        .with_evidence("eval(<redacted>)");
        finding.fingerprint();
        let sarif = to_sarif(&[finding], "0.1.0");
        assert_eq!(sarif["version"], "2.1.0");
        let run = &sarif["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "GUARD-TEST");
        assert_eq!(
            run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            12
        );
    }
}
