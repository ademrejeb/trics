//! High-performance secret detection with redacted evidence.
//!
//! Never returns the raw secret: every match is replaced with `<redacted>` in the
//! evidence string, and the report stores only that redacted evidence.

use std::sync::LazyLock;

use regex::Regex;
use trics_core::models::{Confidence, Engine, Finding, Severity};

struct SecretRule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    confidence: Confidence,
    regex: Regex,
    remediation: &'static str,
}

static RULES: LazyLock<Vec<SecretRule>> = LazyLock::new(|| {
    let rule = |id, title, severity, confidence, pattern: &str, remediation| SecretRule {
        id,
        title,
        severity,
        confidence,
        regex: Regex::new(pattern).expect("static secret regex"),
        remediation,
    };
    vec![
        rule(
            "GUARD-SECRET-AWS",
            "AWS access key",
            Severity::Critical,
            Confidence::High,
            r"AKIA[0-9A-Z]{16}",
            "Rotate the key, remove it from the repository, and use a secret manager or environment injection.",
        ),
        rule(
            "GUARD-SECRET-AWS-SECRET",
            "AWS secret access key",
            Severity::Critical,
            Confidence::High,
            r"(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}",
            "Rotate the credential and load it from a secret store.",
        ),
        rule(
            "GUARD-SECRET-GITHUB",
            "GitHub token",
            Severity::High,
            Confidence::High,
            r"gh[pousr]_[A-Za-z0-9]{36,}",
            "Revoke the token in GitHub settings and inject a scoped token at runtime.",
        ),
        rule(
            "GUARD-SECRET-GITHUB-PAT",
            "GitHub fine-grained token",
            Severity::High,
            Confidence::High,
            r"github_pat_[A-Za-z0-9_]{22,}",
            "Revoke the token and rotate it through a secret manager.",
        ),
        rule(
            "GUARD-SECRET-SLACK",
            "Slack token",
            Severity::High,
            Confidence::High,
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
            "Revoke the Slack token and rotate it.",
        ),
        rule(
            "GUARD-SECRET-STRIPE",
            "Stripe live key",
            Severity::Critical,
            Confidence::High,
            r"[rs]k_live_[0-9A-Za-z]{16,}",
            "Roll the Stripe key immediately and never commit live keys.",
        ),
        rule(
            "GUARD-SECRET-GOOGLE",
            "Google API key",
            Severity::High,
            Confidence::High,
            r"AIza[0-9A-Za-z\-_]{35}",
            "Restrict or rotate the key in Google Cloud console.",
        ),
        rule(
            "GUARD-SECRET-JWT",
            "JSON Web Token",
            Severity::High,
            Confidence::Medium,
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            "Treat JWTs as credentials: revoke the session and move signing material out of source control.",
        ),
        rule(
            "GUARD-SECRET-BEARER",
            "Authorization bearer token",
            Severity::High,
            Confidence::High,
            r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*",
            "Remove the header from source, rotate the token, and use a runtime secret.",
        ),
        rule(
            "GUARD-SECRET-OPENAI",
            "OpenAI-style API key",
            Severity::High,
            Confidence::Medium,
            r"\bsk-[A-Za-z0-9]{20,}\b",
            "Revoke the key and inject it from the environment.",
        ),
        rule(
            "GUARD-SECRET-PASSWORD",
            "Hardcoded password or secret assignment",
            Severity::High,
            Confidence::Medium,
            r#"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\b\s*[:=]\s*["'][^"']{6,}["']"#,
            "Load credentials from a secret manager or environment; replace the committed value and rotate it.",
        ),
        rule(
            "GUARD-SECRET-CONNECTION",
            "Credentials in a connection string",
            Severity::High,
            Confidence::High,
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]+@",
            "Rotate the database password and use a connection string injected at runtime.",
        ),
        rule(
            "GUARD-SECRET-PRIVATE-KEY",
            "Private key material",
            Severity::Critical,
            Confidence::High,
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            "Remove the key, rotate the key pair, and use a secret manager or agent.",
        ),
        rule(
            "GUARD-SECRET-NPM",
            "npm token",
            Severity::High,
            Confidence::High,
            r"\bnpm_[A-Za-z0-9]{36}\b",
            "Revoke the npm token and use trusted publishing or CI secrets.",
        ),
    ]
});

pub fn scan_file(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (index, line) in content.lines().enumerate() {
        findings.extend(scan_line(project_id, path, line, index as u32 + 1));
    }
    findings
}

pub fn scan_line(project_id: &str, path: &str, line: &str, line_no: u32) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in RULES.iter() {
        for found in rule.regex.find_iter(line) {
            let evidence = mask_range(line, found.start(), found.end(), rule.id);
            let mut finding = Finding::new(
                project_id,
                Engine::Guard,
                rule.id,
                rule.title,
                rule.severity,
                rule.confidence,
            )
            .with_location(path, line_no)
            .with_evidence(evidence)
            .with_remediation(rule.remediation);
            finding.description = format!(
                "A pattern matching {} was found. Evidence is redacted by TRICS.",
                rule.title
            );
            finding.references = vec![
                "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
                    .to_string(),
            ];
            finding.fingerprint();
            findings.push(finding);
        }
    }
    for token in line.split(|ch: char| !(ch.is_ascii_alphanumeric() || "+/=_-".contains(ch))) {
        if is_high_entropy_token(token) {
            let evidence = mask_range(
                line,
                line.find(token).unwrap_or(0),
                line.find(token).unwrap_or(0) + token.len(),
                "GUARD-SECRET-ENTROPY",
            );
            let mut finding = Finding::new(
                project_id,
                Engine::Guard,
                "GUARD-SECRET-ENTROPY",
                "High-entropy credential-like value",
                Severity::Medium,
                Confidence::Low,
            )
            .with_location(path, line_no)
            .with_evidence(evidence)
            .with_remediation(
                "If this is a credential, rotate it and load it from a secret manager. If not, add it to the baseline.",
            );
            finding.description =
                "A long, mixed-class token has high entropy. This heuristic can produce false positives; evidence is redacted."
                    .to_string();
            finding.fingerprint();
            findings.push(finding);
        }
    }
    findings
}

fn mask_range(line: &str, start: usize, end: usize, rule: &str) -> String {
    let mut output = String::new();
    output.push_str(&line[..start]);
    output.push_str("<redacted:");
    output.push_str(
        rule.rsplit('-')
            .next()
            .unwrap_or("secret")
            .to_ascii_lowercase()
            .as_str(),
    );
    output.push('>');
    output.push_str(&line[end..]);
    let collapsed = output.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 220 {
        collapsed.chars().take(217).collect::<String>() + "..."
    } else {
        collapsed
    }
}

/// Apply known secret patterns to an arbitrary evidence line.
pub fn redact_line(line: &str) -> String {
    let mut output = line.to_string();
    for rule in RULES.iter() {
        let mut masked = String::new();
        let mut last = 0usize;
        for found in rule.regex.find_iter(&output) {
            masked.push_str(&output[last..found.start()]);
            masked.push_str("<redacted>");
            last = found.end();
        }
        if last > 0 {
            masked.push_str(&output[last..]);
            output = masked;
        }
    }
    let collapsed = output.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 220 {
        collapsed.chars().take(217).collect::<String>() + "..."
    } else {
        collapsed
    }
}

pub fn is_high_entropy_token(token: &str) -> bool {
    if token.len() < 32 || token.len() > 2048 {
        return false;
    }
    if token.starts_with("http") || token.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return false;
    }
    let lower = token.chars().any(|ch| ch.is_ascii_lowercase());
    let upper = token.chars().any(|ch| ch.is_ascii_uppercase());
    let digit = token.chars().any(|ch| ch.is_ascii_digit());
    if !(lower && upper && digit) {
        return false;
    }
    entropy(token) >= 3.7
}

fn entropy(value: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0usize) += 1;
    }
    let len = value.chars().count() as f64;
    counts
        .values()
        .map(|count| {
            let probability = *count as f64 / len;
            -probability * probability.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(source: &str) -> Vec<Finding> {
        scan_file("p", "src/config.ts", source)
    }

    #[test]
    fn detects_github_token_without_leaking_it() {
        let secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let findings = scan(&format!("const token = \"{secret}\";"));
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "GUARD-SECRET-GITHUB"));
        for finding in &findings {
            assert!(!finding.evidence.contains(secret));
            assert!(!finding.description.contains(secret));
        }
    }

    #[test]
    fn detects_private_keys_and_connection_urls() {
        assert!(scan("-----BEGIN OPENSSH PRIVATE KEY-----")
            .iter()
            .any(|finding| finding.rule_id == "GUARD-SECRET-PRIVATE-KEY"));
        let findings = scan("postgres://app:s3cr3t@db.internal/app");
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "GUARD-SECRET-CONNECTION"));
        assert!(!findings[0].evidence.contains("s3cr3t"));
    }

    #[test]
    fn ordinary_code_is_clean() {
        assert!(scan("const port = 8080;\nfunction login() {}").is_empty());
    }

    #[test]
    fn redact_line_masks_assignments() {
        let line = "password = \"hunter2hunter2\"";
        assert!(!redact_line(line).contains("hunter2hunter2"));
    }
}
