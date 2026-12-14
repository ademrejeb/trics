//! End-to-end CLI tests against a temporary project. Everything is local and
//! isolated through TRICS_HOME; Docker and OSV are disabled in the fixture.

use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

struct Fixture {
    temp: TempDir,
    project: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let home = temp.path().join("home");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::create_dir_all(project.join("backend/src/auth")).unwrap();
        std::fs::write(
            project.join(".trics.toml"),
            r#"[project]
name = "cli-fixture"
description = "test"

[atlas]
exclude = ["target/**"]

[lens]
enabled = false

[guard]
fail_on = "high"

[[guard.rules]]
id = "DEMO001"
name = "Demo flag"
severity = "medium"
pattern = 'DEMO_FLAG\s*=\s*true'
file_patterns = ["**/*.rs"]
message = "Demo flag present."
"#,
        )
        .unwrap();
        std::fs::write(
            project.join("src/lib.rs"),
            "// DEMO_FLAG = true\npub fn greet(name: &str) -> String { format!(\"hi {name}\") }\n",
        )
        .unwrap();
        std::fs::write(
            project.join("backend/src/auth/service.ts"),
            "// auth\nconst AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\";\nexport function run(input: string) { return eval(input); }\n",
        )
        .unwrap();
        std::fs::write(project.join("Dockerfile"), "FROM node:latest\nUSER root\n").unwrap();
        std::fs::write(
            project.join("docker-compose.yml"),
            "services:\n  api:\n    build: .\n    privileged: true\n",
        )
        .unwrap();
        std::fs::write(
            project.join("package-lock.json"),
            r#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
        )
        .unwrap();
        std::fs::write(
            project.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        Self {
            temp,
            project,
            home,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_trics"));
        command
            .current_dir(&self.project)
            .env("TRICS_HOME", &self.home)
            .env("NO_COLOR", "1");
        command
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        self.command().args(args).output().unwrap()
    }

    fn json(&self, args: &[&str]) -> serde_json::Value {
        let output = self.run(args);
        assert!(
            output.status.success() || output.status.code() == Some(1),
            "command failed: {:?}\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("invalid JSON for {args:?}: {error}\n{stdout}"))
    }

    fn init(&self) {
        let output = self.run(&["init"]);
        assert!(
            output.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn init_creates_project_state_without_overwriting_config() {
    let fixture = Fixture::new();
    let before = std::fs::read_to_string(fixture.project.join(".trics.toml")).unwrap();
    fixture.init();
    let after = std::fs::read_to_string(fixture.project.join(".trics.toml")).unwrap();
    assert_eq!(
        before, after,
        "init must not overwrite an existing project config"
    );
    assert!(fixture.home.join("trics.db").exists());
    let status = fixture.json(&["--format", "json", "status"]);
    assert_eq!(status["project"]["name"], "cli-fixture");
}

#[test]
fn atlas_index_reports_real_parsed_files() {
    let fixture = Fixture::new();
    fixture.init();
    let index = fixture.json(&["--format", "json", "atlas", "index", "--full", "."]);
    assert!(index["files"].as_u64().unwrap() >= 2);
    assert!(index["symbols"].as_u64().unwrap() >= 1);
    let status = fixture.json(&["--format", "json", "status"]);
    assert_eq!(status["project"]["name"], "cli-fixture");
    assert!(status["files"].as_u64().unwrap() >= 2);
}

#[test]
fn guard_scan_finds_and_redacts_secrets_and_honors_policy_exit_code() {
    let fixture = Fixture::new();
    fixture.init();
    let output = fixture.run(&[
        "--format",
        "json",
        "guard",
        "scan",
        ".",
        "--offline",
        "--no-deps",
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "high findings must block under fail_on=high"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let payload: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = payload["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|finding| finding["rule_id"] == "GUARD-SECRET-AWS"));
    assert!(findings
        .iter()
        .any(|finding| finding["rule_id"] == "GUARD-COMPOSE-PRIVILEGED"));
    assert!(findings
        .iter()
        .any(|finding| finding["rule_id"] == "DEMO001"));
    assert!(
        !stdout.contains("AKIAIOSFODNN7EXAMPLE"),
        "secret evidence must be redacted"
    );
    assert!(payload["osv"]["available"].as_bool() == Some(false));
}

#[test]
fn unified_analysis_persists_report_editor_protocol_and_markdown() {
    let fixture = Fixture::new();
    fixture.init();
    let output = fixture.run(&[
        "--format",
        "json",
        "analyze",
        ".",
        "--offline",
        "--no-images",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["mode"], "full");
    assert!(report["atlas"]["files"].as_u64().unwrap() >= 2);
    assert_eq!(report["lens"]["available"], false);
    assert!(
        report["guard"]["dependency_inventory"]["packages"]
            .as_array()
            .unwrap()
            .len()
            >= 2
    );
    assert!(report["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value.as_str().unwrap().contains("NOT verified")));
    assert!(report["risk"]["composite_index"].as_f64().unwrap() > 0.0);

    let editor = fixture.json(&["--format", "json", "editor"]);
    assert_eq!(editor["protocol_version"], 1);
    assert!(!editor["diagnostics"].as_array().unwrap().is_empty());

    let report_path = fixture.project.join("report.md");
    let output = fixture.run(&[
        "report",
        "--format",
        "markdown",
        "--output",
        report_path.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let markdown = std::fs::read_to_string(&report_path).unwrap();
    assert!(markdown.contains("# TRICS engineering report"));
    assert!(markdown.contains("## Findings"));
}

#[test]
fn config_validation_reports_invalid_project_file_with_exit_two() {
    let fixture = Fixture::new();
    fixture.init();
    std::fs::write(
        fixture.project.join(".trics.toml"),
        "[lens]\nmetrics_interval_seconds = 0\n",
    )
    .unwrap();
    let output = fixture.run(&["config", "validate"]);
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("INVALID"));
}

#[test]
fn completions_are_generated_for_supported_shells() {
    let fixture = Fixture::new();
    for shell in ["powershell", "bash", "zsh", "fish"] {
        let output = fixture.run(&["completions", shell]);
        assert!(output.status.success());
        assert!(!output.stdout.is_empty());
    }
}

#[test]
fn doctor_reports_database_without_requiring_docker() {
    let fixture = Fixture::new();
    fixture.init();
    let output = fixture.run(&["--format", "json", "doctor"]);
    assert_eq!(output.status.code(), Some(0));
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["ok"], true);
    assert!(payload["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["check"] == "database" && check["status"] == "ok"));
}

#[test]
fn paths_are_isolated_in_trics_home() {
    let fixture = Fixture::new();
    fixture.init();
    assert!(fixture.home.join("trics.db").exists());
    assert!(!Path::new("trics.db").exists() || !fixture.temp.path().join("trics.db").exists());
    let config = fixture.json(&["--format", "json", "config", "path"]);
    assert!(config["database"].as_str().unwrap().contains("trics.db"));
}

#[test]
fn changed_analysis_and_impact_use_git_state_without_false_service_claims() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("git unavailable; skipping change-impact integration test");
        return;
    }
    let fixture = Fixture::new();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&fixture.project)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    fixture.init();
    git(&["add", "-A"]);
    git(&["commit", "-qm", "initial"]);
    std::fs::write(
        fixture.project.join("backend/src/auth/service.ts"),
        "// auth changed\nconst AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\";\nexport function run(input: string) { return eval(input); }\n",
    )
    .unwrap();
    let report = fixture.json(&[
        "--format",
        "json",
        "analyze",
        ".",
        "--changed",
        "--offline",
        "--no-images",
    ]);
    assert!(report["changed_files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "backend/src/auth/service.ts"));
    assert!(report["correlations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value["kind"] == "change-security"));
    assert_eq!(
        report["atlas"]["impact"]["affected_services"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let impact = fixture.json(&[
        "--format",
        "json",
        "atlas",
        "impact",
        "--file",
        "backend/src/auth/service.ts",
    ]);
    assert_eq!(impact["changed_files"][0], "backend/src/auth/service.ts");
}

#[test]
fn guard_sarif_output_is_valid_and_uses_rule_metadata() {
    let fixture = Fixture::new();
    fixture.init();
    let output = fixture.run(&[
        "--format",
        "sarif",
        "guard",
        "scan",
        ".",
        "--offline",
        "--no-deps",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let sarif: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn managed_hook_preserves_existing_content_and_has_skip_escape() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("git unavailable; skipping hook integration test");
        return;
    }
    let fixture = Fixture::new();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&fixture.project)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    fixture.init();
    let hooks = fixture.project.join(".git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let hook = hooks.join("pre-commit");
    std::fs::write(&hook, "#!/bin/sh\necho existing-hook\n").unwrap();
    let output = fixture.run(&["guard", "hook", "install"]);
    assert!(output.status.success());
    let content = std::fs::read_to_string(&hook).unwrap();
    assert!(content.contains("existing-hook"));
    assert!(content.contains("TRICS_SKIP"));
    assert!(content.contains("trics guard scan --staged"));
    let backup = std::fs::read_dir(&hooks)
        .unwrap()
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().contains("trics-backup"));
    assert!(backup, "installer must back up an existing hook");
    let status = fixture.json(&["--format", "json", "guard", "hook", "status"]);
    assert_eq!(status["installed"], true);
    let output = fixture.run(&["guard", "hook", "uninstall"]);
    assert!(output.status.success());
    let content = std::fs::read_to_string(&hook).unwrap();
    assert!(!content.contains("trics guard scan --staged"));
}

#[test]
fn baseline_suppresses_existing_fingerprints_and_unblocks_policy() {
    let fixture = Fixture::new();
    fixture.init();
    let first = fixture.run(&[
        "--format",
        "json",
        "guard",
        "scan",
        ".",
        "--offline",
        "--no-deps",
    ]);
    assert_eq!(first.status.code(), Some(1));
    let baseline = fixture.run(&["guard", "baseline", "--output", ".trics-baseline.json"]);
    assert!(baseline.status.success());
    assert!(fixture.project.join(".trics-baseline.json").exists());
    let second = fixture.run(&[
        "--format",
        "json",
        "guard",
        "scan",
        ".",
        "--offline",
        "--no-deps",
    ]);
    assert!(
        second.status.success(),
        "baseline should suppress open findings: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let payload: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    let findings = payload["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(findings
        .iter()
        .all(|finding| finding["status"] == "suppressed"));
}

#[test]
fn capability_manifest_is_agent_safe_and_machine_readable() {
    let fixture = Fixture::new();
    let payload = fixture.json(&["capabilities"]);
    assert_eq!(payload["schema_version"], 1);
    assert_eq!(payload["name"], "trics");
    assert_eq!(payload["safety"]["executes_project_code"], false);
    let commands = payload["commands"].as_array().unwrap();
    assert!(commands
        .iter()
        .any(|command| command["name"] == "atlas.search"));
    let brief = commands
        .iter()
        .find(|command| command["name"] == "brief")
        .expect("brief must be in the capability manifest");
    assert_eq!(brief["read_only"], true);
    assert_eq!(
        brief["argv"],
        serde_json::json!(["--format", "json", "brief", "{{task}}"])
    );
    let props = &brief["input_schema"]["properties"];
    assert_eq!(
        brief["input_schema"]["required"],
        serde_json::json!(["task"])
    );
    assert_eq!(props["budget"]["default"], 1600);
    assert_eq!(props["files"]["default"], 8);
    assert!(commands.iter().all(|command| command["read_only"] == true));
    assert!(commands
        .iter()
        .all(|command| command["argv"].as_array().is_some()));
}

#[test]
fn brief_without_index_returns_valid_empty_envelope() {
    let fixture = Fixture::new();
    fixture.init();
    let payload = fixture.json(&["--format", "json", "brief", "agent context integration"]);
    assert_eq!(payload["schema"], "trics.brief/v1");
    assert_eq!(payload["task"], "agent context integration");
    assert_eq!(payload["project"]["name"], "cli-fixture");
    assert_eq!(payload["index"]["indexed"], false);
    assert_eq!(payload["index"]["files"], 0);
    assert_eq!(payload["index"]["lastIndexedAt"], serde_json::Value::Null);
    for key in [
        "relevant_files",
        "hotspots",
        "findings",
        "architecture",
        "next_queries",
    ] {
        assert!(payload[key].is_array(), "{key} must be an array");
        assert!(payload[key].as_array().unwrap().is_empty());
    }
    assert!(payload["warnings"].is_array());
    assert!(!payload["warnings"].as_array().unwrap().is_empty());
    for key in ["changed", "direct", "transitive", "tests", "services"] {
        assert!(
            payload["impact"][key].is_array(),
            "impact.{key} must be an array"
        );
    }
    assert!(payload["summary"]
        .as_str()
        .unwrap()
        .contains("trics atlas index ."));
    assert!(payload["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap().contains("trics atlas index .")));
    assert!(payload["estimated_tokens"].as_u64().is_some());
}

#[test]
fn brief_after_index_returns_relevant_files_and_honors_budget() {
    let fixture = Fixture::new();
    fixture.init();
    fixture.json(&["--format", "json", "atlas", "index", "--full", "."]);
    let payload = fixture.json(&[
        "--format",
        "json",
        "brief",
        "auth service run",
        "--budget",
        "800",
    ]);
    assert_eq!(payload["schema"], "trics.brief/v1");
    assert_eq!(payload["index"]["indexed"], true);
    assert!(payload["index"]["files"].as_u64().unwrap() >= 2);
    let relevant = payload["relevant_files"].as_array().unwrap();
    assert!(!relevant.is_empty());
    assert!(relevant
        .iter()
        .any(|file| file["path"] == "backend/src/auth/service.ts"));
    assert!(
        payload["estimated_tokens"].as_u64().unwrap() <= 800,
        "estimated_tokens exceeded budget: {}",
        payload["estimated_tokens"]
    );
    assert!(payload["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap().contains("not Git-discovered")));
    for query in payload["next_queries"].as_array().unwrap() {
        let query = query.as_str().unwrap();
        assert!(!query.contains("atlas index"), "mutating query: {query}");
        assert!(!query.contains("atlas rebuild"), "mutating query: {query}");
    }
}

#[test]
fn brief_rejects_empty_task_with_exit_two() {
    let fixture = Fixture::new();
    fixture.init();
    let output = fixture.run(&["--format", "json", "brief", "   "]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("non-empty task"));
}

#[test]
fn brief_on_uninitialized_project_fails_cleanly_without_panicking() {
    let fixture = Fixture::new();
    let output = fixture.run(&["--format", "json", "brief", "anything"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not initialized") || stderr.contains("trics init"));
    assert!(!stderr.contains("panicked"));
}
