//! Human/JSON output helpers and exit-code policy.

use trics_core::models::{Finding, FindingStatus, Severity};

use crate::args::Format;

pub fn resolved_format(explicit: Option<Format>, json: bool) -> Format {
    if json {
        Format::Json
    } else {
        explicit.unwrap_or(Format::Human)
    }
}

pub fn print_json<T: serde::Serialize>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn human_findings(findings: &[Finding]) {
    let open: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .collect();
    if open.is_empty() {
        println!("No open findings.");
        return;
    }
    for finding in open {
        let location = match (&finding.file_path, finding.line) {
            (Some(path), Some(line)) => format!("{path}:{line}"),
            (Some(path), None) => path.clone(),
            _ => finding.scope.clone().unwrap_or_else(|| "project".into()),
        };
        println!(
            "{:<6} {:<6} [{}] {}  ({})",
            finding.severity.as_str().to_uppercase(),
            finding.confidence.as_str(),
            finding.rule_id,
            finding.title,
            location
        );
        if !finding.evidence.is_empty() {
            println!("       evidence: {}", finding.evidence);
        }
        if !finding.remediation.is_empty() {
            println!("       fix: {}", finding.remediation);
        }
    }
}

pub fn print_findings(findings: &[Finding], format: Format) -> anyhow::Result<()> {
    if format == Format::Json {
        print_json(&findings)
    } else {
        human_findings(findings);
        Ok(())
    }
}

pub fn count_by_severity(findings: &[Finding]) -> [usize; 5] {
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
    counts
}

pub fn highest(findings: &[Finding]) -> Option<Severity> {
    findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .map(|finding| finding.severity)
        .max()
}

pub fn parse_severity(value: &str) -> anyhow::Result<Severity> {
    match value.to_ascii_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" | "moderate" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" | "informational" => Ok(Severity::Informational),
        other => Err(anyhow::anyhow!(
            "unknown severity `{other}`; use critical, high, medium, low or info"
        )),
    }
}

pub fn blocked(highest: Option<Severity>, fail_on: Severity) -> bool {
    highest.is_some_and(|severity| severity >= fail_on)
}

pub fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}
