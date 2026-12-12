//! Watch mode: debounced re-analysis without a daemon.

use std::path::{Path, PathBuf};
use std::time::Duration;

use notify::{RecursiveMode, Watcher};
use trics_core::models::FindingStatus;
use trics_engine::EngineOptions;

use crate::args::{Format, WatchArgs};
use crate::context::Context;

pub async fn run(cli: &crate::args::Cli, args: WatchArgs) -> anyhow::Result<i32> {
    let format = crate::output::resolved_format(cli.format, cli.json);
    let mut context = Context::load(Path::new(&args.path), true)?;
    let root = PathBuf::from(&context.project.root);
    let debounce = args
        .debounce
        .unwrap_or(context.config.analysis.watch_debounce_ms)
        .max(100);
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut watcher = notify::RecommendedWatcher::new(
        move |event: Result<notify::Event, notify::Error>| {
            if let Ok(event) = event {
                if event.paths.iter().any(|path| !ignored(path)) {
                    let _ = sender.send(());
                }
            }
        },
        notify::Config::default(),
    )?;
    watcher.watch(&root, RecursiveMode::Recursive)?;
    if !cli.quiet {
        println!(
            "TRICS watch — {} (Ctrl+C to stop, debounce {debounce}ms)",
            root.display()
        );
        println!("Change an engine selection with --atlas/--lens/--guard. Ctrl+C exits cleanly.\n");
    }
    let any_selected = args.atlas || args.lens || args.guard;
    let options = EngineOptions {
        atlas: if any_selected { args.atlas } else { true },
        lens: if any_selected { args.lens } else { true },
        guard: if any_selected { args.guard } else { true },
        changed_only: true,
        offline: context.config.guard.osv.offline,
        update_db: false,
        include_images: false,
        include_layers: false,
        include_dependencies: true,
        full_index: false,
    };
    // Initial run happens immediately; then debounce filesystem events.
    loop {
        match trics_engine::analyze(
            &mut context.project,
            &context.config,
            &context.store,
            &options,
            &context.paths.cache_dir,
        )
        .await
        {
            Ok(report) => {
                if format == Format::Json {
                    println!("{}", serde_json::to_string(&report)?);
                } else if !cli.quiet {
                    let open = report
                        .findings
                        .iter()
                        .filter(|finding| finding.status == FindingStatus::Open)
                        .count();
                    println!(
                        "[{}] {} files changed — {} open findings — {} critical/high — {}",
                        chrono::Local::now().format("%H:%M:%S"),
                        report.changed_files.len(),
                        open,
                        report.risk.critical + report.risk.high,
                        if report.lens.available {
                            "docker ok"
                        } else {
                            "docker unavailable"
                        }
                    );
                }
            }
            Err(error) => eprintln!("analysis failed: {error}"),
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            Some(_) = receiver.recv() => {
                tokio::time::sleep(Duration::from_millis(debounce)).await;
                while receiver.try_recv().is_ok() {}
                // Reload config so `.trics.toml` edits take effect next run.
                match Context::load(&root, true) {
                    Ok(refreshed) => context = refreshed,
                    Err(error) => eprintln!("could not reload project context: {error}"),
                }
            }
        }
    }
    Ok(0)
}

fn ignored(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('\\', "/");
    if text.ends_with("trics.db") || text.contains("trics.db-") || text.ends_with(".trics.toml") {
        return false;
    }
    text.split('/').any(|component| {
        matches!(
            component,
            ".git"
                | "target"
                | "node_modules"
                | "dist"
                | "build"
                | ".venv"
                | "venv"
                | "__pycache__"
                | ".next"
                | ".turbo"
        )
    })
}
