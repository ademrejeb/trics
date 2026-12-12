//! Log parsing with clearly-labelled severity heuristics.

use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SeverityHint {
    Error,
    Warn,
    Info,
    Unknown,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LogLine {
    pub container: Option<String>,
    pub line: String,
    pub severity_hint: SeverityHint,
    /// Always true: severity is a text heuristic, not structured log severity.
    pub heuristic: bool,
}

static ERROR_HINT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(error|fatal|panic|exception|traceback|segfault)\b").unwrap()
});
static WARN_HINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(warn|warning|deprecated)\b").unwrap());

pub fn parse_log_text(text: &str, container: Option<&str>) -> Vec<LogLine> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| LogLine {
            container: container.map(ToString::to_string),
            line: line.to_string(),
            severity_hint: hint(line),
            heuristic: true,
        })
        .collect()
}

pub fn hint(line: &str) -> SeverityHint {
    if ERROR_HINT.is_match(line) {
        SeverityHint::Error
    } else if WARN_HINT.is_match(line) {
        SeverityHint::Warn
    } else if line.contains("INFO") || line.contains("info:") {
        SeverityHint::Info
    } else {
        SeverityHint::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_a_labelled_heuristic() {
        assert_eq!(hint("ERROR database down"), SeverityHint::Error);
        assert_eq!(hint("WARN retrying"), SeverityHint::Warn);
        assert_eq!(hint("request served"), SeverityHint::Unknown);
        let lines = parse_log_text("INFO ok\npanic: boom", Some("api"));
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|line| line.heuristic));
    }
}
