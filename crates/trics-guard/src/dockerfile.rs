//! Dockerfile security checks.

use regex::Regex;
use trics_core::models::{Confidence, Engine, Finding, Severity};

use crate::secrets::redact_line;

static SECRET_ARG: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*(?:ARG|ENV)\s+([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|KEY)[A-Z0-9_]*)\s*[= ]\s*(.+)$",
    )
    .expect("static regex")
});

pub fn scan(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut user: Option<String> = None;
    let mut healthcheck = false;
    let mut base_images: Vec<(u32, String)> = Vec::new();

    for (index, raw) in content.lines().enumerate() {
        let line_no = index as u32 + 1;
        let line = raw.trim();
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("USER ") {
            user = Some(line[5..].trim().to_string());
        }
        if upper.starts_with("HEALTHCHECK") {
            healthcheck = true;
        }
        if upper.starts_with("FROM ") {
            let image = line.split_whitespace().nth(1).unwrap_or("").to_string();
            base_images.push((line_no, image));
        }
        if upper.starts_with("ADD ") && line.to_ascii_lowercase().contains("http") {
            findings.push(
                quick(
                    project_id,
                    path,
                    line_no,
                    "GUARD-DOCKER-ADD-URL",
                    "Remote ADD in Dockerfile",
                    Severity::Medium,
                    Confidence::Medium,
                    "ADD can fetch remote content and change archive extraction behavior. Prefer COPY with a verified local artifact.",
                    line,
                ),
            );
        }
        if upper.starts_with("RUN ") {
            let lower = line.to_ascii_lowercase();
            if (lower.contains("curl ") || lower.contains("wget "))
                && (lower.contains("| sh") || lower.contains("| bash"))
            {
                findings.push(quick(
                    project_id,
                    path,
                    line_no,
                    "GUARD-DOCKER-PIPE-SHELL",
                    "Remote script piped into a shell",
                    Severity::High,
                    Confidence::High,
                    "Pin and verify the script or install a packaged dependency instead.",
                    line,
                ));
            }
            if lower.contains("chmod 777") {
                findings.push(quick(
                    project_id,
                    path,
                    line_no,
                    "GUARD-DOCKER-CHMOD-777",
                    "World-writable permissions",
                    Severity::Medium,
                    Confidence::High,
                    "Grant the minimum permissions required by the runtime user.",
                    line,
                ));
            }
        }
        if let Some(captures) = SECRET_ARG.captures(line) {
            findings.push(quick(
                project_id,
                path,
                line_no,
                "GUARD-DOCKER-SECRET-ARG",
                "Secret passed through build arg or environment",
                Severity::High,
                Confidence::High,
                "Build args and image env are visible in image metadata. Use BuildKit secret mounts and runtime secrets.",
                &format!("{} = <redacted>", &captures[1]),
            ));
        }
    }

    for (line_no, image) in base_images {
        if image.is_empty() || image.contains("scratch") {
            continue;
        }
        let digest = image.contains("@sha256:");
        let tag = image.rsplit(':').next().unwrap_or("");
        if !digest && (tag == "latest" || !image.contains(':')) {
            findings.push(quick(
                project_id,
                path,
                line_no,
                "GUARD-DOCKER-UNPINNED-BASE",
                "Unpinned base image",
                Severity::Medium,
                Confidence::High,
                "Pin the base image by digest or a specific immutable tag for reproducible, auditable builds.",
                &format!("FROM {image}"),
            ));
        }
    }

    match user.as_deref() {
        None => findings.push(quick(
            project_id,
            path,
            1,
            "GUARD-DOCKER-ROOT",
            "No USER instruction",
            Severity::Medium,
            Confidence::Low,
            "The final image may run as root. Add a non-root USER after installing packages.",
            "no USER instruction found",
        )),
        Some(user) if user == "root" || user == "0" => findings.push(quick(
            project_id,
            path,
            1,
            "GUARD-DOCKER-ROOT",
            "Container runs as root",
            Severity::High,
            Confidence::High,
            "Create a dedicated user and switch to it with USER before the entrypoint.",
            &format!("USER {user}"),
        )),
        Some(_) => {}
    }
    if !healthcheck {
        findings.push(quick(
            project_id,
            path,
            1,
            "GUARD-DOCKER-HEALTHCHECK",
            "No HEALTHCHECK instruction",
            Severity::Low,
            Confidence::Medium,
            "Add a healthcheck so orchestrators can detect unhealthy containers.",
            "no HEALTHCHECK instruction found",
        ));
    }
    findings
}

#[allow(clippy::too_many_arguments)]
fn quick(
    project_id: &str,
    path: &str,
    line: u32,
    rule: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    remediation: &str,
    evidence: &str,
) -> Finding {
    let mut finding = Finding::new(project_id, Engine::Guard, rule, title, severity, confidence)
        .with_location(path, line)
        .with_evidence(redact_line(evidence))
        .with_remediation(remediation);
    finding.references = vec!["https://docs.docker.com/develop/security-best-practices/".into()];
    finding.fingerprint();
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_unpinned_base_are_flagged() {
        let findings = scan("p", "Dockerfile", "FROM node:latest\nRUN npm ci\n");
        assert!(findings.iter().any(|f| f.rule_id == "GUARD-DOCKER-ROOT"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "GUARD-DOCKER-UNPINNED-BASE"));
    }

    #[test]
    fn digest_pinned_nonroot_is_clean_of_high_findings() {
        let findings = scan(
            "p",
            "Dockerfile",
            "FROM node:20@sha256:abcdef\nUSER app\nHEALTHCHECK CMD true\n",
        );
        assert!(findings.iter().all(|f| f.severity < Severity::High));
    }

    #[test]
    fn secret_args_are_redacted() {
        let findings = scan("p", "Dockerfile", "ARG NPM_TOKEN=abc123secret\nUSER app\n");
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "GUARD-DOCKER-SECRET-ARG"));
        assert!(findings
            .iter()
            .all(|f| !f.evidence.contains("abc123secret")));
    }
}
