//! Docker Compose configuration security checks.

use regex::Regex;
use serde_yaml_ng::Value;
use trics_core::models::{Confidence, Engine, Finding, Severity};

pub fn is_compose_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    matches!(
        name.as_str(),
        "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
            | "docker-compose.override.yml"
            | "docker-compose.override.yaml"
    ) || (name.starts_with("compose") && (name.ends_with(".yml") || name.ends_with(".yaml")))
        || (name.starts_with("docker-compose.")
            && (name.ends_with(".yml") || name.ends_with(".yaml")))
}

static SECRET_ENV: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r"(?i)^([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|KEY)[A-Z0-9_]*)$").expect("regex")
});

pub fn scan(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    let Ok(value) = serde_yaml_ng::from_str::<Value>(content) else {
        return Vec::new();
    };
    let Some(services) = value.get("services").and_then(Value::as_mapping) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (name, service) in services {
        let Some(name) = name.as_str() else { continue };
        let Some(service) = service.as_mapping() else {
            continue;
        };
        if service.get("privileged").and_then(Value::as_bool) == Some(true) {
            findings.push(rule(
                project_id,
                path,
                name,
                "GUARD-COMPOSE-PRIVILEGED",
                "Privileged container",
                Severity::Critical,
                Confidence::High,
                "Remove privileged: true; grant only the specific capabilities the workload needs.",
            ));
        }
        if service
            .get("network_mode")
            .and_then(Value::as_str)
            .is_some_and(|mode| mode == "host")
        {
            findings.push(rule(
                project_id,
                path,
                name,
                "GUARD-COMPOSE-HOST-NETWORK",
                "Host network mode",
                Severity::High,
                Confidence::High,
                "Use a dedicated bridge network and publish only required ports.",
            ));
        }
        if let Some(volumes) = service.get("volumes").and_then(Value::as_sequence) {
            for volume in volumes {
                let text = volume.as_str().unwrap_or("");
                if text.contains("/var/run/docker.sock") {
                    findings.push(rule(
                        project_id,
                        path,
                        name,
                        "GUARD-COMPOSE-DOCKER-SOCKET",
                        "Docker socket mounted into a container",
                        Severity::Critical,
                        Confidence::High,
                        "A docker.sock mount gives effective host root. Remove it or use a confined proxy with a read-only API.",
                    ));
                } else if text == "/:/host" || text.starts_with("/:/") {
                    findings.push(rule(
                        project_id,
                        path,
                        name,
                        "GUARD-COMPOSE-HOST-ROOT",
                        "Host root mounted into a container",
                        Severity::Critical,
                        Confidence::High,
                        "Mount only the specific directory required, read-only where possible.",
                    ));
                } else if text.starts_with("/etc:") || text.starts_with("/var/lib/docker:") {
                    findings.push(rule(
                        project_id,
                        path,
                        name,
                        "GUARD-COMPOSE-SENSITIVE-MOUNT",
                        "Sensitive host path mounted into a container",
                        Severity::High,
                        Confidence::High,
                        "Avoid mounting host configuration or runtime state; use a dedicated volume.",
                    ));
                }
            }
        }
        if let Some(caps) = service.get("cap_add").and_then(Value::as_sequence) {
            for cap in caps {
                let cap = cap.as_str().unwrap_or("").to_ascii_uppercase();
                if matches!(
                    cap.as_str(),
                    "SYS_ADMIN" | "ALL" | "NET_ADMIN" | "SYS_PTRACE"
                ) {
                    findings.push(rule(
                        project_id,
                        path,
                        name,
                        "GUARD-COMPOSE-CAPABILITIES",
                        "Excessive Linux capabilities",
                        Severity::High,
                        Confidence::High,
                        "Drop all capabilities and add back only the minimal set.",
                    ));
                }
            }
        }
        match service.get("user").and_then(Value::as_str) {
            None => findings.push(rule(
                project_id,
                path,
                name,
                "GUARD-COMPOSE-ROOT-USER",
                "Container user not set",
                Severity::Medium,
                Confidence::Low,
                "Set user: \"1000:1000\" (or a named non-root user) to avoid running as root.",
            )),
            Some(user) if user == "root" || user == "0" || user == "0:0" => findings.push(rule(
                project_id,
                path,
                name,
                "GUARD-COMPOSE-ROOT-USER",
                "Container runs as root",
                Severity::High,
                Confidence::High,
                "Run as a dedicated non-root user.",
            )),
            _ => {}
        }
        if let Some(image) = service.get("image").and_then(Value::as_str) {
            if !image.contains("@sha256:") {
                let tag = image.rsplit(':').next().unwrap_or("");
                if tag == "latest" || !image.contains(':') {
                    findings.push(rule(
                        project_id,
                        path,
                        name,
                        "GUARD-COMPOSE-UNPINNED-IMAGE",
                        "Unpinned service image",
                        Severity::Medium,
                        Confidence::High,
                        "Pin the image by digest or an immutable version tag.",
                    ));
                }
            }
        }
        if let Some(environment) = service.get("environment") {
            for (key, value) in environment_entries(environment) {
                if SECRET_ENV.is_match(&key) && !value.trim().is_empty() && !value.starts_with("${")
                {
                    findings.push(rule_with_evidence(
                        project_id,
                        path,
                        name,
                        "GUARD-COMPOSE-SECRET-ENV",
                        "Literal secret in Compose environment",
                        Severity::High,
                        Confidence::High,
                        "Move the value to an untracked .env file or a secret manager; rotate the exposed value.",
                        &format!("{key}=<redacted>"),
                    ));
                }
            }
        }
        for port in published_ports(service.get("ports")) {
            let host_ip = port.0.as_deref();
            if host_ip == Some("127.0.0.1") || host_ip == Some("::1") {
                continue;
            }
            let container_port = port.1;
            let database =
                [5432, 3306, 6379, 27017, 9200, 5672, 2375, 2376].contains(&container_port);
            findings.push(rule(
                project_id,
                path,
                name,
                if database {
                    "GUARD-COMPOSE-DATABASE-PORT"
                } else {
                    "GUARD-COMPOSE-PUBLIC-PORT"
                },
                if database {
                    "Database port published beyond localhost"
                } else {
                    "Service port published on all interfaces"
                },
                if database { Severity::High } else { Severity::Medium },
                Confidence::Medium,
                if database {
                    "Do not publish database ports; keep them on the Compose network or bind to 127.0.0.1."
                } else {
                    "Bind published ports to 127.0.0.1 unless external access is required."
                },
            ));
        }
        let limits = service.get("mem_limit").is_some()
            || service.get("cpus").is_some()
            || service
                .get("deploy")
                .and_then(|deploy| deploy.get("resources"))
                .and_then(|resources| resources.get("limits"))
                .is_some()
            || service.get("cpu_quota").is_some();
        if !limits {
            findings.push(rule(
                project_id,
                path,
                name,
                "GUARD-COMPOSE-RESOURCE-LIMITS",
                "No CPU/memory limits",
                Severity::Low,
                Confidence::Medium,
                "Set mem_limit and cpus (or deploy.resources.limits) to bound resource use.",
            ));
        }
    }
    findings
}

fn environment_entries(environment: &Value) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    match environment {
        Value::Mapping(map) => {
            for (key, value) in map {
                let key = key.as_str().unwrap_or("").to_string();
                let value = match value {
                    Value::String(value) => value.clone(),
                    Value::Null => String::new(),
                    other => serde_yaml_ng::to_string(other).unwrap_or_default(),
                };
                entries.push((key, value));
            }
        }
        Value::Sequence(sequence) => {
            for item in sequence {
                if let Some(text) = item.as_str() {
                    let (key, value) = text.split_once('=').unwrap_or((text, ""));
                    entries.push((key.to_string(), value.to_string()));
                }
            }
        }
        _ => {}
    }
    entries
}

/// (host ip, container port)
fn published_ports(ports: Option<&Value>) -> Vec<(Option<String>, u16)> {
    let mut result = Vec::new();
    let Some(ports) = ports else {
        return result;
    };
    let Value::Sequence(sequence) = ports else {
        return result;
    };
    for entry in sequence {
        match entry {
            Value::String(text) => {
                let mut parts = text.split(':').collect::<Vec<_>>();
                let container = parts.pop().unwrap_or("").split('/').next().unwrap_or("");
                let Ok(port) = container.parse::<u16>() else {
                    continue;
                };
                let host_ip = if parts.len() >= 2 {
                    Some(parts[parts.len() - 2].to_string())
                } else {
                    None
                };
                result.push((host_ip, port));
            }
            Value::Number(number) => {
                if let Some(port) = number.as_u64().and_then(|value| u16::try_from(value).ok()) {
                    result.push((None, port));
                }
            }
            Value::Mapping(map) => {
                let published = map
                    .get("published")
                    .and_then(|value| match value {
                        Value::Number(number) => number.as_u64(),
                        Value::String(text) => text.parse().ok(),
                        _ => None,
                    })
                    .and_then(|value| u16::try_from(value).ok());
                let target = map
                    .get("target")
                    .and_then(|value| match value {
                        Value::Number(number) => number.as_u64(),
                        Value::String(text) => text.parse().ok(),
                        _ => None,
                    })
                    .and_then(|value| u16::try_from(value).ok());
                if let Some(port) = target.or(published) {
                    let host_ip = map
                        .get("host_ip")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    result.push((host_ip, port));
                }
            }
            _ => {}
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn rule(
    project_id: &str,
    path: &str,
    service: &str,
    rule_id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    remediation: &str,
) -> Finding {
    rule_with_evidence(
        project_id,
        path,
        service,
        rule_id,
        title,
        severity,
        confidence,
        remediation,
        &format!("service {service}"),
    )
}

#[allow(clippy::too_many_arguments)]
fn rule_with_evidence(
    project_id: &str,
    path: &str,
    service: &str,
    rule_id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    remediation: &str,
    evidence: &str,
) -> Finding {
    let mut finding = Finding::new(
        project_id,
        Engine::Guard,
        rule_id,
        title,
        severity,
        confidence,
    )
    .with_location(path, 1)
    .with_evidence(evidence)
    .with_remediation(remediation);
    finding.scope = Some(service.to_string());
    finding.fingerprint();
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPOSE: &str = r#"
services:
  db:
    image: postgres:latest
    privileged: true
    ports:
      - "5432:5432"
    environment:
      POSTGRES_PASSWORD: "hunter2hunter2"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
  web:
    image: app:1.2.3
    user: "1000:1000"
    ports:
      - "127.0.0.1:8080:80"
    mem_limit: 256m
"#;

    #[test]
    fn compose_risks_are_detected() {
        let findings = scan("p", "docker-compose.yml", COMPOSE);
        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains(&"GUARD-COMPOSE-PRIVILEGED"));
        assert!(rules.contains(&"GUARD-COMPOSE-DOCKER-SOCKET"));
        assert!(rules.contains(&"GUARD-COMPOSE-DATABASE-PORT"));
        assert!(rules.contains(&"GUARD-COMPOSE-SECRET-ENV"));
        assert!(!findings
            .iter()
            .any(|f| f.evidence.contains("hunter2hunter2")));
    }

    #[test]
    fn localhost_bind_is_not_published_publicly() {
        let findings = scan("p", "docker-compose.yml", COMPOSE);
        assert!(
            !findings
                .iter()
                .any(|f| f.scope.as_deref() == Some("web")
                    && f.rule_id == "GUARD-COMPOSE-PUBLIC-PORT")
        );
    }

    #[test]
    fn non_compose_files_are_ignored_by_detection() {
        assert!(is_compose_file("docker-compose.yml"));
        assert!(is_compose_file("infra/compose.prod.yaml"));
        assert!(!is_compose_file("k8s/deployment.yaml"));
    }
}
