//! TRICS CLI library: command dispatch shared by the binary and tests.

pub mod args;
pub mod brief;
pub mod commands;
pub mod context;
pub mod output;

use clap::Parser;

use args::{Cli, Command};

pub async fn run() -> anyhow::Result<i32> {
    dispatch(Cli::parse()).await
}

pub async fn dispatch(cli: Cli) -> anyhow::Result<i32> {
    match cli.command.clone() {
        None | Some(Command::Tui) => {
            let context = context::Context::load(std::env::current_dir()?, false)?;
            trics_tui::run(
                context.project,
                context.config,
                context.paths.db_path,
                context.paths.cache_dir,
            )?;
            Ok(0)
        }
        Some(Command::Init(args)) => commands::admin::init(&cli, args.hook).map(|_| 0),
        Some(Command::Doctor) => commands::admin::doctor(&cli).await,
        Some(Command::Status) => commands::admin::status(&cli).map(|_| 0),
        Some(Command::Brief(args)) => commands::brief::brief(&cli, args),
        Some(Command::Config(args)) => commands::admin::config(&cli, args.command),
        Some(Command::Project(args)) => commands::admin::project(&cli, args.command).map(|_| 0),
        Some(Command::Atlas(args)) => commands::atlas::run(&cli, args.command),
        Some(Command::Lens(args)) => commands::lens::run(&cli, args.command).await,
        Some(Command::Guard(args)) => commands::guard::run(&cli, args.command).await,
        Some(Command::Analyze(args)) => commands::analyze::analyze(&cli, args).await,
        Some(Command::Report(args)) => commands::analyze::report(&cli, args),
        Some(Command::Watch(args)) => commands::watch::run(&cli, args).await,
        Some(Command::Editor { analyze }) => commands::editor::editor(&cli, analyze).await,
        Some(Command::Capabilities) => commands::capabilities::capabilities(&cli),
        Some(Command::Completions { shell }) => commands::admin::completions(shell).map(|_| 0),
    }
}
