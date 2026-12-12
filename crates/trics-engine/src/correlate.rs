//! Evidence-backed cross-engine correlation.
//!
//! Two facts are linked only when there is a concrete shared path, Compose build
//! context, Compose service mapping or changed-file relationship. Name matching
//! is explicitly labelled as a heuristic in the evidence.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use trics_core::models::{ComposeService, ContainerSnapshot, Finding, FindingStatus};
use trics_core::report::{Correlation, ImpactSummary};

pub fn build(
    findings: &[Finding],
    changed: &[String],
    impact: Option<&ImpactSummary>,
    services: &[ComposeService],
    containers: &[ContainerSnapshot],
) -> Vec<Correlation> {
    let open: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .collect();
    let changed_set: HashSet<&str> = changed.iter().map(String::as_str).collect();
    let mut correlations = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |correlation: Correlation| {
        let key = format!("{}|{}", correlation.kind, correlation.title);
        if seen.insert(key) {
            correlations.push(correlation);
        }
    };

    // Changed file that also carries a security finding.
    let mut by_file: std::collections::BTreeMap<&str, Vec<&Finding>> = Default::default();
    for finding in &open {
        if let Some(path) = finding.file_path.as_deref() {
            by_file.entry(path).or_default().push(finding);
        }
    }
    for (file, file_findings) in &by_file {
        if changed_set.contains(file) {
            let mut evidence: Vec<String> = vec![format!("{file} is modified in the working tree")];
            evidence.extend(
                file_findings
                    .iter()
                    .map(|finding| format!("{} [{}]", finding.rule_id, finding.severity.as_str())),
            );
            push(Correlation {
                kind: "change-security".into(),
                title: format!("Security-sensitive modified file: {file}"),
                description: "The same file is both modified and reported by Guard/Lens. Review the change and the finding together before merging.".into(),
                evidence,
                finding_ids: file_findings.iter().map(|finding| finding.id.clone()).collect(),
                files: vec![file.to_string()],
                service: None,
            });
        }
    }

    // High-impact component changed in the working tree.
    if let Some(impact) = impact {
        for changed_file in changed {
            if let Some(path) = impact
                .paths
                .iter()
                .find(|path| path.first().is_some_and(|first| first == changed_file))
            {
                let mut evidence = vec![format!("changed: {changed_file}")];
                evidence.extend(
                    path.iter()
                        .skip(1)
                        .map(|step| format!("depends on: {step}")),
                );
                push(Correlation {
                    kind: "high-impact-change".into(),
                    title: format!("Changed component has dependents: {changed_file}"),
                    description: format!(
                        "{} direct and {} transitive dependents were resolved for this change.",
                        impact.direct_dependents.len(),
                        impact.transitive_dependents.len()
                    ),
                    evidence,
                    finding_ids: by_file
                        .get(changed_file.as_str())
                        .map(|items| items.iter().map(|finding| finding.id.clone()).collect())
                        .unwrap_or_default(),
                    files: path.clone(),
                    service: None,
                });
            }
        }
    }

    // Compose service ↔ changed files/findings, only with concrete evidence.
    for service in services {
        let compose_dir = Path::new(&service.compose_file)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let build_dir = service.build.as_deref().map(|build| {
            let path = Path::new(build);
            if path.is_absolute() {
                build.to_string()
            } else {
                compose_dir.join(path).to_string_lossy().replace('\\', "/")
            }
        });
        let mut evidence = Vec::new();
        let mut files = BTreeSet::new();
        let mut finding_ids = Vec::new();
        if let Some(build_dir) = &build_dir {
            for file in changed {
                if file.starts_with(build_dir.trim_end_matches('/')) {
                    evidence.push(format!(
                        "changed file {file} is inside Compose build context {build_dir}"
                    ));
                    files.insert(file.clone());
                }
            }
            for finding in &open {
                if let Some(file) = finding.file_path.as_deref() {
                    if file.starts_with(build_dir.trim_end_matches('/')) {
                        evidence.push(format!(
                            "finding {} is inside build context {build_dir}",
                            finding.rule_id
                        ));
                        finding_ids.push(finding.id.clone());
                        files.insert(file.to_string());
                    }
                }
            }
        }
        for file in changed {
            let segments: Vec<&str> = file.split('/').collect();
            if segments.iter().any(|segment| *segment == service.name) {
                evidence.push(format!(
                    "heuristic: path segment `{}` matches Compose service name (no build resolution)",
                    service.name
                ));
                files.insert(file.clone());
            }
        }
        for container in containers {
            if container.compose_service.as_deref() == Some(service.name.as_str()) {
                if let Some(finding) = open.iter().find(|finding| {
                    finding.engine == trics_core::models::Engine::Lens
                        && finding.scope.as_deref()
                            == Some(format!("container:{}", container.name).as_str())
                }) {
                    evidence.push(format!(
                        "container {} is the runtime for this service and has finding {}",
                        container.name, finding.rule_id
                    ));
                    finding_ids.push(finding.id.clone());
                }
            }
        }
        if !evidence.is_empty() {
            push(Correlation {
                kind: "service-impact".into(),
                title: format!("Compose service affected: {}", service.name),
                description: if finding_ids.is_empty() {
                    "The service build context or a path segment is involved in this change. Inspect and test the service.".to_string()
                } else {
                    "The service is involved in this change and has open findings. Treat it as the priority surface.".to_string()
                },
                evidence,
                finding_ids,
                files: files.into_iter().collect(),
                service: Some(service.name.clone()),
            });
        }
    }

    // Docker configuration findings apply to the services declared in that file.
    for finding in &open {
        let Some(file) = finding.file_path.as_deref() else {
            continue;
        };
        let related: Vec<&ComposeService> = services
            .iter()
            .filter(|service| service.compose_file == file)
            .collect();
        if related.is_empty() {
            continue;
        }
        push(Correlation {
            kind: "compose-risk".into(),
            title: format!("Compose security finding in {file}"),
            description: format!(
                "Finding {} applies to the Compose file that declares {} service(s).",
                finding.rule_id,
                related.len()
            ),
            evidence: vec![
                format!(
                    "{}:{} {}",
                    file,
                    finding.line.unwrap_or(1),
                    finding.evidence
                ),
                format!(
                    "services: {}",
                    related
                        .iter()
                        .map(|service| service.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ],
            finding_ids: vec![finding.id.clone()],
            files: vec![file.to_string()],
            service: None,
        });
    }
    correlations
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{Confidence, Engine, Severity};

    fn finding(path: &str, line: u32) -> Finding {
        let mut finding = Finding::new(
            "p",
            Engine::Guard,
            "TEST",
            "test",
            Severity::High,
            Confidence::High,
        )
        .with_location(path, line)
        .with_evidence("evidence");
        finding.id = format!("id-{path}");
        finding.fingerprint();
        finding
    }

    fn service() -> ComposeService {
        ComposeService {
            name: "api".into(),
            image: Some("api:1".into()),
            build: Some("./api".into()),
            ports: vec![],
            depends_on: vec![],
            networks: vec![],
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
    fn only_correlates_with_evidence() {
        let findings = vec![finding("api/src/auth.rs", 4), finding("other/x.rs", 1)];
        let changed = vec!["api/src/auth.rs".to_string()];
        let correlations = build(&findings, &changed, None, &[service()], &[]);
        assert!(correlations
            .iter()
            .any(|correlation| correlation.kind == "change-security"));
        assert!(correlations
            .iter()
            .any(|correlation| correlation.service.as_deref() == Some("api")));
        assert!(!correlations
            .iter()
            .any(|correlation| correlation.files.iter().any(|file| file == "other/x.rs")));
    }
}
