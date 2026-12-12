//! Evidence-based relationships between Compose services and running containers.

use std::collections::{HashMap, HashSet};

use trics_core::models::{ComposeService, ContainerSnapshot};

#[derive(Debug, Clone, serde::Serialize)]
pub struct Relationship {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub evidence: String,
    /// Configured relationships come from Compose; runtime links require labels.
    pub configured: bool,
}

pub fn build(services: &[ComposeService], containers: &[ContainerSnapshot]) -> Vec<Relationship> {
    let mut edges: Vec<Relationship> = Vec::new();
    let mut seen = HashSet::new();
    let by_file: HashMap<&str, Vec<&ComposeService>> = {
        let mut map: HashMap<&str, Vec<&ComposeService>> = HashMap::new();
        for service in services {
            map.entry(service.compose_file.as_str())
                .or_default()
                .push(service);
        }
        map
    };
    let mut push = |edge: Relationship| {
        let key = format!("{}|{}|{}", edge.from, edge.to, edge.kind);
        if seen.insert(key) {
            edges.push(edge);
        }
    };
    for file_services in by_file.values() {
        let names: HashSet<&str> = file_services
            .iter()
            .map(|service| service.name.as_str())
            .collect();
        for service in file_services {
            for dependency in &service.depends_on {
                if names.contains(dependency.as_str()) {
                    push(Relationship {
                        from: service.name.clone(),
                        to: dependency.clone(),
                        kind: "depends_on".into(),
                        evidence: format!("compose depends_on in {}", service.compose_file),
                        configured: true,
                    });
                }
            }
            for network in &service.networks {
                for other in file_services {
                    if service.name != other.name && other.networks.contains(network) {
                        push(Relationship {
                            from: service.name.clone(),
                            to: other.name.clone(),
                            kind: "network".into(),
                            evidence: format!("shared compose network `{network}`"),
                            configured: true,
                        });
                    }
                }
            }
            let service_volumes: HashSet<&str> = service
                .volumes
                .iter()
                .filter_map(|volume| volume.split(':').next())
                .filter(|volume| !volume.starts_with('.') && !volume.starts_with('/'))
                .collect();
            for other in file_services {
                if service.name == other.name {
                    continue;
                }
                for volume in &other.volumes {
                    if let Some(name) = volume.split(':').next() {
                        if service_volumes.contains(name) {
                            push(Relationship {
                                from: service.name.clone(),
                                to: other.name.clone(),
                                kind: "volume".into(),
                                evidence: format!("shared named volume `{name}`"),
                                configured: true,
                            });
                        }
                    }
                }
            }
        }
    }
    for container in containers {
        if let (Some(project), Some(service)) =
            (&container.compose_project, &container.compose_service)
        {
            let from = format!("{project}/{service}");
            push(Relationship {
                from,
                to: container.name.clone(),
                kind: "runtime".into(),
                evidence: format!(
                    "compose labels on container {} (project={project}, service={service})",
                    container.name
                ),
                configured: true,
            });
        }
    }
    edges
}

pub fn to_mermaid(edges: &[Relationship]) -> String {
    let mut output = String::from("flowchart LR\n");
    let mut nodes = HashSet::new();
    for edge in edges {
        for node in [&edge.from, &edge.to] {
            if nodes.insert(node.clone()) {
                output.push_str(&format!("  \"{}\"[{}]\n", node, node));
            }
        }
        output.push_str(&format!(
            "  \"{}\" -->|{}| \"{}\"\n",
            edge.from, edge.kind, edge.to
        ));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(name: &str, depends_on: Vec<&str>) -> ComposeService {
        ComposeService {
            name: name.into(),
            image: Some("img:1".into()),
            build: None,
            ports: vec![],
            depends_on: depends_on.into_iter().map(ToString::to_string).collect(),
            networks: vec!["default".into()],
            volumes: vec![],
            environment: vec![],
            privileged: false,
            user: None,
            read_only: false,
            cap_add: vec![],
            healthcheck: false,
            restart: None,
            compose_file: "docker-compose.yml".into(),
        }
    }

    #[test]
    fn configured_dependencies_are_edges() {
        let edges = build(&[service("api", vec!["db"]), service("db", vec![])], &[]);
        assert!(edges
            .iter()
            .any(|edge| edge.kind == "depends_on" && edge.from == "api" && edge.to == "db"));
        assert!(to_mermaid(&edges).starts_with("flowchart LR"));
    }
}
