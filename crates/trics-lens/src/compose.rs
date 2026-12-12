//! Docker Compose parsing for services and relationships.

use std::path::Path;

use serde_yaml_ng::Value;
use trics_core::models::ComposeService;

#[derive(Debug, Clone)]
pub struct ComposeFile {
    pub path: String,
    pub services: Vec<ComposeService>,
}

pub fn discover(root: &Path) -> (Vec<String>, Vec<ComposeService>) {
    let mut files = Vec::new();
    let mut services = Vec::new();
    let mut builder = ignore::WalkBuilder::new(root);
    builder.hidden(false).git_ignore(true).max_depth(Some(3));
    for entry in builder.build().flatten() {
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if !is_compose_name(name) {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .map(|value| value.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| path.to_string_lossy().replace('\\', "/"));
        if let Ok(file) = parse_compose_file(path) {
            files.push(relative.clone());
            services.extend(file.services.into_iter().map(|mut service| {
                service.compose_file = relative.clone();
                service
            }));
        }
    }
    files.sort();
    (files, services)
}

pub fn is_compose_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
            | "docker-compose.override.yml"
            | "docker-compose.override.yaml"
            | "compose.override.yml"
            | "compose.override.yaml"
    ) || (lower.starts_with("docker-compose.") || lower.starts_with("compose."))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

pub fn parse_compose_file(path: &Path) -> trics_core::TricsResult<ComposeFile> {
    let text = std::fs::read_to_string(path)?;
    let value: Value = serde_yaml_ng::from_str(&text)
        .map_err(|error| trics_core::TricsError::Invalid(format!("{}: {error}", path.display())))?;
    let mut services = Vec::new();
    if let Some(map) = value.get("services").and_then(Value::as_mapping) {
        for (name, service) in map {
            let Some(name) = name.as_str() else { continue };
            let Some(service) = service.as_mapping() else {
                continue;
            };
            services.push(ComposeService {
                name: name.to_string(),
                image: string(service.get("image")),
                build: service.get("build").map(|build| match build {
                    Value::String(text) => text.clone(),
                    other => serde_yaml_ng::to_string(other).unwrap_or_default(),
                }),
                ports: string_list(service.get("ports")),
                depends_on: depends_on(service.get("depends_on")),
                networks: string_list(service.get("networks")),
                volumes: string_list(service.get("volumes")),
                environment: environment(service.get("environment")),
                privileged: service
                    .get("privileged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                user: string(service.get("user")),
                read_only: service
                    .get("read_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                cap_add: string_list(service.get("cap_add")),
                healthcheck: service.get("healthcheck").is_some(),
                restart: string(service.get("restart")),
                compose_file: path.to_string_lossy().replace('\\', "/"),
            });
        }
    }
    Ok(ComposeFile {
        path: path.to_string_lossy().replace('\\', "/"),
        services,
    })
}

fn string(value: Option<&Value>) -> Option<String> {
    value.and_then(|value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(boolean) => Some(boolean.to_string()),
        _ => None,
    })
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Sequence(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(text) => text.clone(),
                other => serde_yaml_ng::to_string(other).unwrap_or_default(),
            })
            .collect(),
        Some(Value::String(text)) => vec![text.clone()],
        _ => Vec::new(),
    }
}

fn depends_on(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Mapping(map)) => map
            .keys()
            .filter_map(|key| key.as_str().map(ToString::to_string))
            .collect(),
        other => string_list(other),
    }
}

fn environment(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Mapping(map)) => map
            .iter()
            .map(|(key, value)| {
                let key = key.as_str().unwrap_or("");
                match value {
                    Value::String(text) => format!("{key}={text}"),
                    Value::Null => key.to_string(),
                    other => format!(
                        "{key}={}",
                        serde_yaml_ng::to_string(other).unwrap_or_default()
                    ),
                }
            })
            .collect(),
        other => string_list(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_services_and_dependencies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docker-compose.yml");
        std::fs::write(
            &path,
            r#"
services:
  api:
    image: app:1.2.3
    depends_on: [db]
    ports: ["8080:8080"]
    environment:
      DEBUG: "false"
  db:
    image: postgres:16
    volumes: ["pgdata:/var/lib/postgresql/data"]
volumes:
  pgdata:
"#,
        )
        .unwrap();
        let file = parse_compose_file(&path).unwrap();
        assert_eq!(file.services.len(), 2);
        let api = file
            .services
            .iter()
            .find(|service| service.name == "api")
            .unwrap();
        assert_eq!(api.depends_on, vec!["db"]);
        assert_eq!(api.ports, vec!["8080:8080"]);
    }

    #[test]
    fn compose_filename_detection() {
        assert!(is_compose_name("docker-compose.yml"));
        assert!(is_compose_name("compose.ci.yaml"));
        assert!(!is_compose_name("deployment.yaml"));
    }
}
