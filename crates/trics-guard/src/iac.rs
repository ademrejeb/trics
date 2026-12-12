//! Infrastructure-as-code checks: Kubernetes manifests, Terraform and CI configs.

use regex::Regex;
use serde_yaml_ng::Value;
use trics_core::models::{Confidence, Engine, Finding, Severity};

pub fn scan(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    let lower = path.to_ascii_lowercase();
    let mut findings = Vec::new();
    if lower.ends_with(".tf") || lower.ends_with(".tfvars") {
        findings.extend(terraform(project_id, path, content));
    }
    if lower.contains(".github/workflows/") && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
    {
        findings.extend(github_actions(project_id, path, content));
    }
    if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        findings.extend(kubernetes(project_id, path, content));
    }
    findings
}

#[allow(clippy::too_many_arguments)]
fn finding(
    project_id: &str,
    path: &str,
    rule: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    evidence: &str,
    remediation: &str,
) -> Finding {
    let mut finding = Finding::new(project_id, Engine::Guard, rule, title, severity, confidence)
        .with_location(path, 1)
        .with_evidence(evidence)
        .with_remediation(remediation);
    finding.references = vec!["https://kubernetes.io/docs/concepts/security/".into()];
    finding.fingerprint();
    finding
}

fn kubernetes(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    if !content.contains("apiVersion:") || !content.contains("kind:") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for document in content.split("\n---") {
        let Ok(value) = serde_yaml_ng::from_str::<Value>(document) else {
            continue;
        };
        let kind = value.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind.is_empty() {
            continue;
        }
        if kind == "Service" {
            let service_type = value
                .get("spec")
                .and_then(|spec| spec.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(service_type, "LoadBalancer" | "NodePort") {
                findings.push(finding(
                    project_id,
                    path,
                    "GUARD-IAC-K8S-PUBLIC-SERVICE",
                    "Kubernetes service exposed outside the cluster",
                    Severity::Medium,
                    Confidence::High,
                    &format!("{kind} type {service_type}"),
                    "Use ClusterIP plus an explicit ingress with authentication and network policy.",
                ));
            }
        }
        if kind == "Secret" {
            let has_inline = ["data", "stringData"]
                .iter()
                .any(|key| value.get(*key).and_then(Value::as_mapping).is_some());
            if has_inline {
                findings.push(finding(
                    project_id,
                    path,
                    "GUARD-IAC-K8S-INLINE-SECRET",
                    "Credentials stored inline in a Kubernetes manifest",
                    Severity::High,
                    Confidence::Medium,
                    "Secret data is present in this manifest file",
                    "Keep manifests out of secret material; use External Secrets or a sealed-secret flow.",
                ));
            }
        }
        walk_k8s(project_id, path, &value, "spec", &mut findings);
    }
    findings
}

fn walk_k8s(
    project_id: &str,
    path: &str,
    value: &Value,
    location: &str,
    findings: &mut Vec<Finding>,
) {
    match value {
        Value::Mapping(map) => {
            if map.get("privileged").and_then(Value::as_bool) == Some(true) {
                findings.push(finding(
                    project_id,
                    path,
                    "GUARD-IAC-K8S-PRIVILEGED",
                    "Privileged Kubernetes container",
                    Severity::Critical,
                    Confidence::High,
                    &format!("{location}.securityContext.privileged = true"),
                    "Remove privileged: true and grant only required capabilities.",
                ));
            }
            for key in ["hostNetwork", "hostPID", "hostIPC"] {
                if map.get(key).and_then(Value::as_bool) == Some(true) {
                    findings.push(finding(
                        project_id,
                        path,
                        "GUARD-IAC-K8S-HOST-NAMESPACE",
                        "Kubernetes host namespace enabled",
                        Severity::High,
                        Confidence::High,
                        &format!("{location}.{key} = true"),
                        "Keep workloads in their own namespaces unless explicitly required and reviewed.",
                    ));
                }
            }
            if map.get("hostPath").is_some() {
                findings.push(finding(
                    project_id,
                    path,
                    "GUARD-IAC-K8S-HOSTPATH",
                    "hostPath volume in a Kubernetes workload",
                    Severity::High,
                    Confidence::Medium,
                    &format!("{location}.hostPath"),
                    "Use a dedicated volume type; hostPath exposes the node filesystem.",
                ));
            }
            if map.get("runAsUser").and_then(Value::as_i64) == Some(0) {
                findings.push(finding(
                    project_id,
                    path,
                    "GUARD-IAC-K8S-ROOT",
                    "Kubernetes workload runs as UID 0",
                    Severity::High,
                    Confidence::High,
                    &format!("{location}.securityContext.runAsUser = 0"),
                    "Run as a non-root UID and set runAsNonRoot: true.",
                ));
            }
            if map.get("runAsNonRoot").and_then(Value::as_bool) == Some(false) {
                findings.push(finding(
                    project_id,
                    path,
                    "GUARD-IAC-K8S-ROOT",
                    "runAsNonRoot explicitly disabled",
                    Severity::Medium,
                    Confidence::High,
                    &format!("{location}.securityContext.runAsNonRoot = false"),
                    "Set runAsNonRoot: true.",
                ));
            }
            if let Some(capabilities) = map.get("capabilities").and_then(|value| value.get("add")) {
                if let Some(items) = capabilities.as_sequence() {
                    for item in items {
                        let capability = item.as_str().unwrap_or("").to_ascii_uppercase();
                        if matches!(capability.as_str(), "SYS_ADMIN" | "ALL" | "NET_ADMIN") {
                            findings.push(finding(
                                project_id,
                                path,
                                "GUARD-IAC-K8S-CAPABILITIES",
                                "Excessive Kubernetes capabilities",
                                Severity::High,
                                Confidence::High,
                                &format!(
                                    "{location}.securityContext.capabilities.add {capability}"
                                ),
                                "Drop ALL capabilities and add back the minimal set.",
                            ));
                        }
                    }
                }
            }
            if let Some(containers) = map.get("containers").and_then(Value::as_sequence) {
                for container in containers {
                    let has_limits = container
                        .get("resources")
                        .and_then(|resources| resources.get("limits"))
                        .is_some();
                    if !has_limits {
                        findings.push(finding(
                            project_id,
                            path,
                            "GUARD-IAC-K8S-RESOURCE-LIMITS",
                            "Container without resource limits",
                            Severity::Low,
                            Confidence::Medium,
                            &format!("{location}.containers[]"),
                            "Set resources.requests and resources.limits for CPU and memory.",
                        ));
                    }
                }
            }
            for (key, child) in map {
                let key = key.as_str().unwrap_or("");
                let child_location = format!("{location}.{key}");
                walk_k8s(project_id, path, child, &child_location, findings);
            }
        }
        Value::Sequence(items) => {
            for (index, child) in items.iter().enumerate() {
                let child_location = format!("{location}[{index}]");
                walk_k8s(project_id, path, child, &child_location, findings);
            }
        }
        _ => {}
    }
}

static TF_PUBLIC: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r#"0\.0\.0\.0/0"#).unwrap());
static TF_ACTION_STAR: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r#"actions\s*=\s*\[\s*"\*"|"Action"\s*:\s*"\*""#).unwrap()
});
static TF_PUBLIC_ACL: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r#"acl\s*=\s*"public-read""#).unwrap());
static TF_FORCE_DESTROY: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r#"force_destroy\s*=\s*true"#).unwrap());
static TF_NO_ENCRYPTION: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r#"encrypted\s*=\s*false"#).unwrap());
static TF_SECRET: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r#"(?i)(password|secret|token|api_key)\s*=\s*"([^"]+)""#).unwrap()
});

fn terraform(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let line_no = index as u32 + 1;
        let mut add =
            |rule: &str, title: &str, severity: Severity, evidence: &str, remediation: &str| {
                let mut finding = Finding::new(
                    project_id,
                    Engine::Guard,
                    rule,
                    title,
                    severity,
                    Confidence::Medium,
                )
                .with_location(path, line_no)
                .with_evidence(evidence)
                .with_remediation(remediation);
                finding.fingerprint();
                findings.push(finding);
            };
        if TF_PUBLIC.is_match(line) {
            add(
                "GUARD-IAC-TF-PUBLIC-CIDR",
                "Terraform rule allows the whole internet",
                Severity::High,
                line.trim(),
                "Restrict CIDR blocks to known networks.",
            );
        }
        if TF_ACTION_STAR.is_match(line) {
            add(
                "GUARD-IAC-TF-WILDCARD-ACTION",
                "Terraform IAM grant uses a wildcard action",
                Severity::High,
                line.trim(),
                "List the minimum required IAM actions.",
            );
        }
        if TF_PUBLIC_ACL.is_match(line) {
            add(
                "GUARD-IAC-TF-PUBLIC-ACL",
                "Storage bucket is publicly readable",
                Severity::High,
                line.trim(),
                "Use private ACLs and explicit authenticated access.",
            );
        }
        if TF_FORCE_DESTROY.is_match(line) {
            add(
                "GUARD-IAC-TF-FORCE-DESTROY",
                "Terraform storage can be destroyed with contents",
                Severity::Medium,
                line.trim(),
                "Disable force_destroy for stateful resources.",
            );
        }
        if TF_NO_ENCRYPTION.is_match(line) {
            add(
                "GUARD-IAC-TF-UNENCRYPTED",
                "Terraform resource disables encryption",
                Severity::High,
                line.trim(),
                "Enable provider-level encryption.",
            );
        }
        if let Some(captures) = TF_SECRET.captures(line) {
            let mut finding = Finding::new(
                project_id,
                Engine::Guard,
                "GUARD-IAC-TF-PLAINTEXT-SECRET",
                "Plaintext secret in Terraform configuration",
                Severity::High,
                Confidence::High,
            )
            .with_location(path, line_no)
            .with_evidence(format!("{} = <redacted>", &captures[1]))
            .with_remediation(
                "Use a secret manager or sensitive variables supplied at apply time.",
            );
            finding.fingerprint();
            findings.push(finding);
        }
    }
    findings
}

fn github_actions(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    let Ok(value) = serde_yaml_ng::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let text = content.to_ascii_lowercase();
    if text.contains("pull_request_target") {
        findings.push(finding(
            project_id,
            path,
            "GUARD-IAC-CI-PR-TARGET",
            "pull_request_target can expose repository secrets",
            Severity::High,
            Confidence::Medium,
            "workflow uses pull_request_target",
            "Prefer pull_request for untrusted code; never run fork code with secrets.",
        ));
    }
    if let Some(permissions) = value.get("permissions") {
        let write_all = permissions.as_str() == Some("write-all")
            || permissions
                .as_mapping()
                .map(|map| map.iter().any(|(_, value)| value.as_str() == Some("write")))
                .unwrap_or(false);
        if write_all {
            findings.push(finding(
                project_id,
                path,
                "GUARD-IAC-CI-WRITE-PERMISSIONS",
                "Workflow requests broad write permissions",
                Severity::High,
                Confidence::High,
                "permissions grants write access",
                "Set read-only defaults and grant write only to the job that needs it.",
            ));
        }
    }
    fn walk(value: &Value, findings: &mut Vec<Finding>, project_id: &str, path: &str) {
        match value {
            Value::Mapping(map) => {
                for (key, child) in map {
                    if key.as_str() == Some("uses") {
                        if let Some(uses) = child.as_str() {
                            let unpinned = !uses.contains('@')
                                || uses.ends_with("@main")
                                || uses.ends_with("@master")
                                || uses.split('@').nth(1).is_some_and(|reference| {
                                    reference.len() < 7
                                        && !reference.starts_with('v')
                                        && !reference
                                            .chars()
                                            .all(|ch| ch.is_ascii_digit() || ch == '.')
                                });
                            if unpinned {
                                let mut finding = Finding::new(
                                    project_id,
                                    Engine::Guard,
                                    "GUARD-IAC-CI-UNPINNED-ACTION",
                                    "GitHub Action is not pinned to a commit",
                                    Severity::Medium,
                                    Confidence::Medium,
                                )
                                .with_location(path, 1)
                                .with_evidence(uses.to_string())
                                .with_remediation("Pin third-party actions by full commit SHA.");
                                finding.fingerprint();
                                findings.push(finding);
                            }
                        }
                    }
                    walk(child, findings, project_id, path);
                }
            }
            Value::Sequence(items) => {
                for item in items {
                    walk(item, findings, project_id, path);
                }
            }
            _ => {}
        }
    }
    walk(&value, &mut findings, project_id, path);
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kubernetes_privileged_container_is_flagged() {
        let manifest = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            privileged: true
            runAsUser: 0
"#;
        let findings = scan("p", "k8s/deployment.yaml", manifest);
        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains(&"GUARD-IAC-K8S-PRIVILEGED"));
        assert!(rules.contains(&"GUARD-IAC-K8S-ROOT"));
    }

    #[test]
    fn terraform_public_cidr_is_flagged() {
        let content = "cidr_blocks = [\"0.0.0.0/0\"]\n";
        let findings = scan("p", "infra/main.tf", content);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "GUARD-IAC-TF-PUBLIC-CIDR"));
    }

    #[test]
    fn actions_workflow_write_permissions_are_flagged() {
        let content = "on: pull_request_target\npermissions: write-all\njobs: {}\n";
        let findings = scan("p", ".github/workflows/ci.yml", content);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "GUARD-IAC-CI-WRITE-PERMISSIONS"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "GUARD-IAC-CI-PR-TARGET"));
    }
}
