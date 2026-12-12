//! init / doctor / status / config / project / completions.

use std::io::Write;

use anyhow::Context as _;
use trics_core::config::Config;
use trics_core::project::discover_project;
use trics_core::store::FindingFilter;
use trics_core::Paths;
use trics_integrations::{hook_status, install_hook, GitRepo};

use crate::args::{Cli, ConfigCommand, Format, ProjectCommand, Shell};
use crate::context::{write_minimal_project_config, Context};
use crate::output::{print_json, resolved_format};
use trics_core::Store as _;

pub fn init(cli: &Cli, hook: bool) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let cwd = std::env::current_dir()?;
    let root = discover_project(&cwd)?;
    let paths = Paths::resolve()?;
    paths.ensure()?;
    let wrote = write_minimal_project_config(&root)?;
    let context = Context::load(&root.root, true)?;
    let mut installed = None;
    if hook {
        let Some(git) = GitRepo::discover(&root.root) else {
            anyhow::bail!(
                "--hook requested but no Git repository was found under {}",
                root.root.display()
            );
        };
        let status = install_hook(&git, context.config.guard.fail_on.as_str())?;
        installed = Some(status);
    }
    if format == Format::Json {
        print_json(&serde_json::json!({
            "project": context.project,
            "root": context.root.root,
            "config_written": wrote,
            "config_path": context.project_config_path(),
            "database": context.store.path().display().to_string(),
            "hook": installed,
        }))?;
    } else if !cli.quiet {
        println!("TRICS initialized");
        println!("  project: {}", context.project.name);
        println!("  root:    {}", context.root.root.display());
        println!(
            "  config:  {} ({})",
            context.project_config_path().display(),
            if wrote { "created" } else { "kept existing" }
        );
        println!("  database:{}", context.store.path().display());
        if let Some(status) = installed {
            println!("  hook:    {} — {}", status.path.display(), status.note);
        }
        println!("\nNext: `trics analyze .` or `trics` for the dashboard.");
    }
    Ok(())
}

pub async fn doctor(cli: &Cli) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let paths = Paths::resolve().context("resolve TRICS paths")?;
    paths.ensure().context("create TRICS directories")?;
    let base_config = Config::load_file(&paths.config_path);
    let mut checks = Vec::new();
    let mut critical_failure = false;

    checks.push(serde_json::json!({
        "check": "binary",
        "status": "ok",
        "detail": format!("trics {} ({}/{})", trics_core::VERSION, std::env::consts::OS, std::env::consts::ARCH),
    }));
    match &base_config {
        Ok(config) => checks.push(serde_json::json!({
            "check": "config",
            "status": "ok",
            "detail": format!("{} ({})", paths.config_path.display(), if paths.config_path.exists() { "present" } else { "defaults" }),
            "project_rules": config.guard.rules.len(),
        })),
        Err(error) => {
            critical_failure = true;
            checks.push(serde_json::json!({
                "check": "config",
                "status": "error",
                "detail": error.to_string(),
            }));
        }
    }

    let database = trics_storage::SqliteStore::open(&paths.db_path);
    match database {
        Ok(store) => {
            let integrity = store
                .integrity_check()
                .unwrap_or_else(|error| vec![error.to_string()]);
            let ok = integrity.iter().all(|line| line.eq_ignore_ascii_case("ok"));
            if !ok {
                critical_failure = true;
            }
            checks.push(serde_json::json!({
                "check": "database",
                "status": if ok { "ok" } else { "error" },
                "detail": format!("{} — integrity: {}", paths.db_path.display(), integrity.join(", ")),
            }));
        }
        Err(error) => {
            critical_failure = true;
            checks.push(serde_json::json!({
                "check": "database",
                "status": "error",
                "detail": error.to_string(),
            }));
        }
    }

    let cwd = std::env::current_dir()?;
    match GitRepo::discover(&cwd) {
        Some(git) => checks.push(serde_json::json!({
            "check": "git",
            "status": "ok",
            "detail": format!("branch {} at {}", git.branch(), git.head_short()),
        })),
        None => checks.push(serde_json::json!({
            "check": "git",
            "status": "warn",
            "detail": "no Git repository found; change impact and hooks are unavailable",
        })),
    }

    let docker = match trics_lens::LensClient::connect(None).await {
        Ok(client) => client.probe().await,
        Err(error) => trics_lens::DockerProbe {
            available: false,
            endpoint: "unavailable".into(),
            message: error.to_string(),
            ..Default::default()
        },
    };
    checks.push(serde_json::json!({
        "check": "docker",
        "status": if docker.available { "ok" } else { "warn" },
        "detail": docker.message,
        "endpoint": docker.endpoint,
        "server_version": docker.server_version,
    }));

    let cache = paths.cache_dir.join("osv-cache.json");
    checks.push(serde_json::json!({
        "check": "osv-cache",
        "status": if cache.exists() { "ok" } else { "warn" },
        "detail": if cache.exists() {
            format!("cached vulnerability data at {}", cache.display())
        } else {
            "no OSV cache yet; the first dependency scan requires network unless --offline is used".to_string()
        },
    }));

    if format == Format::Json {
        print_json(&serde_json::json!({
            "ok": !critical_failure,
            "checks": checks,
        }))?;
    } else {
        println!("TRICS doctor\n");
        for check in &checks {
            let status = check["status"].as_str().unwrap_or("?");
            let symbol = match status {
                "ok" => "OK",
                "warn" => "WARN",
                _ => "FAIL",
            };
            println!(
                "[{symbol:>4}] {:<14} {}",
                check["check"].as_str().unwrap_or(""),
                check["detail"].as_str().unwrap_or("")
            );
        }
        println!(
            "\nCritical state: {}",
            if critical_failure {
                "configuration/database needs attention"
            } else {
                "healthy"
            }
        );
    }
    Ok(if critical_failure { 2 } else { 0 })
}

pub fn status(cli: &Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let files = context.store.list_files(&context.project.id)?;
    let symbols = context.store.list_symbols(&context.project.id)?;
    let edges = context.store.list_edges(&context.project.id)?;
    let findings = context
        .store
        .list_findings(&context.project.id, &FindingFilter::default())?;
    let containers = context.store.list_containers(&context.project.id)?;
    let images = context.store.list_images(&context.project.id)?;
    let services = context.store.list_compose_services(&context.project.id)?;
    let analyses = context.store.list_analyses(&context.project.id, 5)?;
    let scans = context.store.list_scans(&context.project.id, 10)?;
    let severity = crate::output::count_by_severity(&findings);
    let open = findings
        .iter()
        .filter(|finding| finding.status == trics_core::models::FindingStatus::Open)
        .count();
    if format == Format::Json {
        print_json(&serde_json::json!({
            "project": context.project,
            "root": context.root.root,
            "git": context.git.as_ref().map(|git| serde_json::json!({"branch": git.branch(), "head": git.head_short()})),
            "files": files.len(),
            "symbols": symbols.len(),
            "edges": edges.len(),
            "findings": {
                "open": open,
                "critical": severity[0],
                "high": severity[1],
                "medium": severity[2],
                "low": severity[3],
                "informational": severity[4],
            },
            "docker": {
                "containers": containers.len(),
                "images": images.len(),
                "compose_services": services.len(),
            },
            "last_analyses": analyses,
            "recent_scans": scans,
        }))?;
    } else if !cli.quiet {
        println!(
            "Project: {}  ({})",
            context.project.name,
            context.root.root.display()
        );
        if let Some(git) = &context.git {
            println!("Git:     {} @ {}", git.branch(), git.head_short());
        }
        println!(
            "Indexed: {} files, {} symbols, {} edges",
            files.len(),
            symbols.len(),
            edges.len()
        );
        println!(
            "Findings: {} open ({} critical, {} high, {} medium, {} low)",
            open, severity[0], severity[1], severity[2], severity[3]
        );
        println!(
            "Docker:  {} containers, {} images, {} compose services",
            containers.len(),
            images.len(),
            services.len()
        );
        println!("Database: {}", context.store.path().display());
        if let Some(analysis) = analyses.first() {
            println!(
                "Last analysis: {} ({}) at {}",
                analysis.id,
                analysis.status,
                analysis.started_at.to_rfc3339()
            );
        } else {
            println!("Last analysis: never — run `trics analyze .`");
        }
    }
    Ok(())
}

pub fn config(cli: &Cli, command: ConfigCommand) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let paths = Paths::resolve()?;
    paths.ensure()?;
    match command {
        ConfigCommand::Show => {
            let context = Context::load(std::env::current_dir()?, false).ok();
            let config = context
                .as_ref()
                .map(|context| context.config.clone())
                .unwrap_or(Config::load_file(&paths.config_path)?);
            if format == Format::Json {
                print_json(&config)?;
            } else {
                print!("{}", toml::to_string_pretty(&config)?);
            }
        }
        ConfigCommand::Path => {
            let project_path = discover_project(std::env::current_dir()?)
                .map(|root| root.root.join(".trics.toml"))
                .unwrap_or_else(|_| {
                    std::env::current_dir()
                        .unwrap_or_default()
                        .join(".trics.toml")
                });
            if format == Format::Json {
                print_json(&serde_json::json!({
                    "global": paths.config_path,
                    "project": project_path,
                    "database": paths.db_path,
                    "cache": paths.cache_dir,
                }))?;
            } else {
                println!("global:   {}", paths.config_path.display());
                println!("project:  {}", project_path.display());
                println!("database: {}", paths.db_path.display());
                println!("cache:    {}", paths.cache_dir.display());
            }
        }
        ConfigCommand::Validate => {
            let base = Config::load_file(&paths.config_path)?;
            let cwd = std::env::current_dir()?;
            let mut project_error = None;
            if let Ok(root) = discover_project(&cwd) {
                if root.root.join(".trics.toml").is_file() {
                    if let Err(error) = crate::context::load_effective_config(&base, &root) {
                        project_error = Some(error.to_string());
                    }
                }
            }
            if format == Format::Json {
                print_json(&serde_json::json!({
                    "global": "valid",
                    "project": project_error.as_deref().unwrap_or("valid"),
                }))?;
            } else if let Some(error) = &project_error {
                println!("global configuration: valid");
                println!("project configuration: INVALID — {error}");
            } else {
                println!("Configuration valid.");
            }
            if project_error.is_some() {
                return Ok(2);
            }
        }
        ConfigCommand::Init => {
            if paths.config_path.exists() {
                anyhow::bail!(
                    "{} already exists; TRICS never overwrites user configuration",
                    paths.config_path.display()
                );
            }
            let config = Config::default();
            std::fs::write(&paths.config_path, toml::to_string_pretty(&config)?)?;
            if format == Format::Json {
                print_json(&serde_json::json!({"written": paths.config_path}))?;
            } else {
                println!("Wrote {}", paths.config_path.display());
            }
        }
    }
    Ok(0)
}

pub fn project(cli: &Cli, command: ProjectCommand) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let paths = Paths::resolve()?;
    paths.ensure()?;
    let store = trics_storage::SqliteStore::open(&paths.db_path)?;
    match command {
        ProjectCommand::List => {
            let projects = store.list_projects()?;
            if format == Format::Json {
                print_json(&projects)?;
            } else if cli.quiet {
                for project in projects {
                    println!("{}", project.id);
                }
            } else {
                println!("{:<38}  {:<22}  root", "id", "name");
                for project in projects {
                    println!("{:<38}  {:<22}  {}", project.id, project.name, project.root);
                }
            }
        }
        ProjectCommand::Info => {
            let context = Context::load(std::env::current_dir()?, false)?;
            if format == Format::Json {
                print_json(&context.project)?;
            } else if !cli.quiet {
                println!("id:          {}", context.project.id);
                println!("name:        {}", context.project.name);
                println!("root:        {}", context.project.root);
                println!("description: {}", context.project.description);
                println!("created:     {}", context.project.created_at.to_rfc3339());
                println!(
                    "last index:  {}",
                    context
                        .project
                        .last_indexed_at
                        .map(|value| value.to_rfc3339())
                        .unwrap_or_else(|| "never".into())
                );
                println!(
                    "last analysis: {}",
                    context
                        .project
                        .last_analysis_at
                        .map(|value| value.to_rfc3339())
                        .unwrap_or_else(|| "never".into())
                );
            }
        }
    }
    Ok(())
}

pub fn completions(shell: Shell) -> anyhow::Result<()> {
    let mut command = <Cli as clap::CommandFactory>::command();
    let shell = match shell {
        Shell::Powershell => clap_complete::Shell::PowerShell,
        Shell::Bash => clap_complete::Shell::Bash,
        Shell::Zsh => clap_complete::Shell::Zsh,
        Shell::Fish => clap_complete::Shell::Fish,
    };
    let mut stdout = std::io::stdout();
    clap_complete::generate(shell, &mut command, "trics", &mut stdout);
    stdout.flush()?;
    Ok(())
}

pub fn hook(cli: &Cli, command: crate::args::HookCommand) -> anyhow::Result<i32> {
    let format = resolved_format(cli.format, cli.json);
    let cwd = std::env::current_dir()?;
    let Some(git) = GitRepo::discover(&cwd) else {
        anyhow::bail!("no Git repository found under {}", cwd.display());
    };
    let result = match command {
        crate::args::HookCommand::Install => {
            let context = Context::load(&cwd, false)?;
            Some(install_hook(&git, context.config.guard.fail_on.as_str())?)
        }
        crate::args::HookCommand::Uninstall => Some(trics_integrations::uninstall_hook(&git)?),
        crate::args::HookCommand::Status => Some(hook_status(&git)?),
    };
    if format == Format::Json {
        print_json(&serde_json::json!({
            "path": result.as_ref().map(|status| status.path.display().to_string()),
            "installed": result.as_ref().map(|status| status.installed),
            "has_existing_content": result.as_ref().map(|status| status.has_existing_content),
            "skip": result.as_ref().map(|status| status.skip_mechanism.clone()),
            "note": result.as_ref().map(|status| status.note.clone()),
        }))?;
    } else if let Some(status) = result {
        println!("hook:     {}", status.path.display());
        println!("installed:{}", if status.installed { "yes" } else { "no" });
        println!("skip:     {}", status.skip_mechanism);
        println!("note:     {}", status.note);
    }
    Ok(0)
}
