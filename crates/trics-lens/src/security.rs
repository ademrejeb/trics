//! Docker runtime security checks. These use real inspect data and never
//! change container configuration.

use trics_core::models::{Confidence, ContainerSnapshot, Engine, Finding, Severity};

const DB_PORTS: [(&str, &str); 6] = [
    ("5432", "PostgreSQL"),
    ("3306", "MySQL/MariaDB"),
    ("6379", "Redis"),
    ("27017", "MongoDB"),
    ("9200", "Elasticsearch"),
    ("5672", "RabbitMQ"),
];

pub fn scan(project_id: &str, containers: &[ContainerSnapshot]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for container in containers {
        let scope = format!("container:{}", container.name);
        let mut add = |rule: &str,
                       title: &str,
                       severity: Severity,
                       confidence: Confidence,
                       evidence: String,
                       remediation: &str| {
            findings.push(Finding {
                id: uuid::Uuid::new_v4().to_string(),
                project_id: project_id.to_string(),
                engine: Engine::Lens,
                rule_id: rule.to_string(),
                title: title.to_string(),
                description: format!(
                    "Container `{}` uses image `{}` (state: {}).",
                    container.name, container.image, container.state
                ),
                severity,
                confidence,
                file_path: None,
                line: None,
                column: None,
                end_line: None,
                evidence,
                remediation: remediation.to_string(),
                references: vec![],
                detected_at: trics_core::models::now(),
                status: trics_core::models::FindingStatus::Open,
                fingerprint: String::new(),
                suppression_reason: None,
                scope: Some(scope.clone()),
            });
        };
        if container.privileged {
            add(
                "LENS-DOCKER-PRIVILEGED",
                "Privileged container",
                Severity::Critical,
                Confidence::High,
                "HostConfig.Privileged = true".into(),
                "Remove `privileged: true`; grant only the specific capabilities required.",
            );
        }
        if container.host_network {
            add(
                "LENS-DOCKER-HOST-NETWORK",
                "Container shares the host network namespace",
                Severity::High,
                Confidence::High,
                "HostConfig.NetworkMode = host".into(),
                "Use a dedicated bridge network and publish only required ports.",
            );
        }
        if container.docker_socket_mount {
            add(
                "LENS-DOCKER-SOCKET",
                "Docker socket mounted into container",
                Severity::Critical,
                Confidence::High,
                "mount source contains /var/run/docker.sock".into(),
                "Mounting the Docker socket grants host-level control. Remove it or use a restricted proxy.",
            );
        }
        if container
            .user
            .as_deref()
            .is_some_and(|user| user == "root" || user == "0" || user.starts_with("0:"))
        {
            add(
                "LENS-DOCKER-ROOT-USER",
                "Container runs as root",
                Severity::High,
                Confidence::High,
                format!("Config.User = {}", container.user.as_deref().unwrap_or("")),
                "Set a non-root `user:` in the image or Compose service.",
            );
        } else if container.user.as_deref().unwrap_or("").is_empty() {
            add(
                "LENS-DOCKER-ROOT-USER-DEFAULT",
                "Container user is unspecified (image default may be root)",
                Severity::Medium,
                Confidence::Low,
                "Config.User is empty; the image default applies and is often root.".into(),
                "Declare an explicit non-root user so the effective identity is auditable.",
            );
        }
        for capability in &container.cap_add {
            if matches!(
                capability.as_str(),
                "SYS_ADMIN" | "ALL" | "NET_ADMIN" | "SYS_PTRACE"
            ) {
                add(
                    "LENS-DOCKER-CAPABILITY",
                    "Excessive Linux capability",
                    Severity::High,
                    Confidence::High,
                    format!("HostConfig.CapAdd contains {capability}"),
                    "Drop capabilities and add only the minimum required ones.",
                );
            }
        }
        if container.memory_limit == 0 {
            add(
                "LENS-DOCKER-NO-MEMORY-LIMIT",
                "Container has no memory limit",
                Severity::Low,
                Confidence::High,
                "HostConfig.Memory is 0 (unlimited).".into(),
                "Set a memory limit (for example `mem_limit: 512m`) to prevent host pressure.",
            );
        }
        if let Some(port) = container
            .ports
            .iter()
            .find(|port| port_exposes_database(port))
        {
            let local_only = port.starts_with("127.0.0.1") || port.starts_with("::1");
            if !local_only {
                add(
                    "LENS-DOCKER-DB-PORT",
                    "Database port published on an external interface",
                    Severity::High,
                    Confidence::Medium,
                    port.clone(),
                    "Bind database ports to 127.0.0.1 or remove the publish entry; use an internal network.",
                );
            }
        }
    }
    findings
}

fn port_exposes_database(port: &str) -> bool {
    if !port.contains("->") {
        return false;
    }
    DB_PORTS.iter().any(|(number, _)| {
        port.contains(&format!("->{number}/")) || port.contains(&format!(":{number}->"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container() -> ContainerSnapshot {
        ContainerSnapshot {
            id: "id".into(),
            name: "db".into(),
            image: "postgres:16".into(),
            state: "running".into(),
            status: "Up".into(),
            ports: vec!["0.0.0.0:5432->5432/tcp".into()],
            compose_project: None,
            compose_service: None,
            cpu_percent: 0.0,
            memory_used: 0,
            memory_limit: 0,
            memory_percent: 0.0,
            network_rx: 0,
            network_tx: 0,
            block_read: 0,
            block_write: 0,
            pids: 0,
            restarts: 0,
            uptime_seconds: 0,
            privileged: true,
            host_network: false,
            docker_socket_mount: false,
            mounts: vec![],
            user: Some("root".into()),
            cap_add: vec!["SYS_ADMIN".into()],
            exit_code: None,
            health: None,
            sampled_at: None,
        }
    }

    #[test]
    fn dangerous_runtime_config_is_flagged() {
        let findings = scan("p", &[container()]);
        let rules: Vec<&str> = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert!(rules.contains(&"LENS-DOCKER-PRIVILEGED"));
        assert!(rules.contains(&"LENS-DOCKER-ROOT-USER"));
        assert!(rules.contains(&"LENS-DOCKER-CAPABILITY"));
        assert!(rules.contains(&"LENS-DOCKER-DB-PORT"));
        assert!(rules.contains(&"LENS-DOCKER-NO-MEMORY-LIMIT"));
    }
}
