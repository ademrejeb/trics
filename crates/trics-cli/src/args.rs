//! Clap command surface. Every command has help; no hidden shell execution.

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Human,
    Json,
    Sarif,
    Markdown,
    Html,
    Mermaid,
    Dot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    Powershell,
    Bash,
    Zsh,
    Fish,
}

#[derive(Debug, Parser)]
#[command(
    name = "trics",
    version,
    about = "TRICS — unified engineering intelligence: code atlas, Docker lens and security guard",
    long_about = "TRICS analyzes a project locally: Atlas indexes code and dependencies, Lens observes Docker, Guard finds security issues. Nothing is mutated, no cloud account is required, and analysis never executes project code."
)]
pub struct Cli {
    /// Output format. `json` is stable for automation.
    #[arg(long, global = true, value_enum)]
    pub format: Option<Format>,
    /// Shorthand for --format json.
    #[arg(long, global = true)]
    pub json: bool,
    /// Suppress non-essential human output.
    #[arg(long, global = true)]
    pub quiet: bool,
    /// Accepted for scripting parity; TRICS emits no ANSI color when piped.
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Increase diagnostic logging (error, warn, info, debug, trace).
    #[arg(long, global = true, default_value = "warn")]
    pub log_level: String,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Initialize a project, local database and `.trics.toml`.
    Init(InitArgs),
    /// Diagnose installation, database, Git, Docker and configuration.
    Doctor,
    /// Show the current project's intelligence status.
    Status,
    /// Produce one compact repository briefing for a task (read-only, persisted index).
    Brief(BriefArgs),
    /// Read or validate configuration.
    Config(ConfigArgs),
    /// Inspect known projects.
    Project(ProjectArgs),
    /// Codebase intelligence (index, graph, cycles, impact, hotspots, search).
    Atlas(AtlasArgs),
    /// Docker observability (containers, stats, logs, images, relationships).
    Lens(LensArgs),
    /// Security analysis (secrets, dependencies, code, Docker/IaC, hooks).
    Guard(GuardArgs),
    /// Run the unified analysis pipeline and produce a report.
    Analyze(AnalyzeArgs),
    /// Render the latest unified report.
    Report(ReportArgs),
    /// Watch project changes and re-run selected engines.
    Watch(WatchArgs),
    /// Open the terminal dashboard.
    Tui,
    /// Emit the stable editor integration protocol (diagnostics as JSON).
    Editor {
        /// Analyze before producing diagnostics (otherwise latest persisted findings are used).
        #[arg(long)]
        analyze: bool,
    },
    /// Emit a machine-readable capability manifest for agents and editors.
    Capabilities,
    /// Print shell completions.
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Install a pre-commit Guard hook after initialization.
    #[arg(long)]
    pub hook: bool,
}

#[derive(Debug, Clone, Args)]
pub struct BriefArgs {
    /// Task or change intent to brief on.
    pub task: String,
    /// Approximate token budget for the serialized brief.
    #[arg(long, default_value_t = 1600)]
    pub budget: usize,
    /// Maximum number of relevant files to include.
    #[arg(long, default_value_t = 8)]
    pub files: usize,
}

#[derive(Debug, Clone, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ConfigCommand {
    /// Print the effective configuration as TOML.
    Show,
    /// Print the configuration and project file paths.
    Path,
    /// Validate global and project configuration.
    Validate,
    /// Write a default global configuration file.
    Init,
}

#[derive(Debug, Clone, Args)]
pub struct ProjectArgs {
    #[command(subcommand)]
    pub command: ProjectCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ProjectCommand {
    /// List projects known to this database.
    List,
    /// Show the project detected from the current directory.
    Info,
}

#[derive(Debug, Clone, Args)]
pub struct AtlasArgs {
    #[command(subcommand)]
    pub command: AtlasCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AtlasCommand {
    /// Index source files incrementally (or fully).
    Index {
        /// Force re-parsing of every file.
        #[arg(long)]
        full: bool,
        /// Path of the project (default: current directory).
        #[arg(default_value = ".")]
        path: String,
    },
    /// Show index metadata and counts.
    Status,
    /// Rebuild the index from scratch.
    Rebuild {
        #[arg(default_value = ".")]
        path: String,
    },
    /// Export the dependency graph.
    Graph {
        /// Restrict the starting node to one project-relative file.
        #[arg(long)]
        file: Option<String>,
        /// Traversal depth from the starting file (default 2).
        #[arg(long, default_value_t = 2)]
        depth: usize,
    },
    /// Detect file-level circular dependencies.
    Cycles,
    /// Analyze impact of changed files (working tree unless --file is given).
    Impact {
        /// Explicit changed files (repeatable).
        #[arg(long = "file")]
        files: Vec<String>,
    },
    /// List high-impact components.
    Hotspots,
    /// Check configured architecture boundaries.
    Architecture {
        /// Exit non-zero when violations exist.
        #[arg(long)]
        check: bool,
    },
    /// List dead-code candidates with confidence and caveats.
    DeadCode,
    /// Search symbols, files and graph relationships.
    Search { query: String },
}

#[derive(Debug, Clone, Args)]
pub struct LensArgs {
    #[command(subcommand)]
    pub command: LensCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum LensCommand {
    /// List containers, optionally with live stats.
    Ps {
        #[arg(long)]
        all: bool,
        /// Include live CPU/memory samples (slower).
        #[arg(long)]
        stats: bool,
    },
    /// Show one snapshot of container resource usage.
    Stats,
    /// Live-refresh container statistics.
    Watch {
        #[arg(long, default_value_t = 3)]
        interval: u64,
    },
    /// Print container logs.
    Logs {
        #[arg(value_name = "CONTAINER")]
        container: String,
        #[arg(long, default_value_t = 100)]
        tail: usize,
        /// Poll for new lines until interrupted.
        #[arg(long)]
        follow: bool,
        /// Write logs to a file (line-oriented; sensitive data is not filtered).
        #[arg(long)]
        output: Option<String>,
    },
    /// List images with size and tags.
    Images {
        #[arg(long)]
        layers: bool,
    },
    /// Inspect one image, its layers, or compare two images.
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
    /// Export configured Compose service relationships (Mermaid in human mode).
    Graph,
    /// Show runtime container security findings.
    Security,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ImageCommand {
    /// Show image metadata.
    Inspect { image: String },
    /// Show image layers and sizes.
    Layers { image: String },
    /// Compare two images by size and layer identity.
    Compare { left: String, right: String },
}

#[derive(Debug, Clone, Args)]
pub struct GuardArgs {
    #[command(subcommand)]
    pub command: GuardCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum GuardCommand {
    /// Scan source, configuration and dependencies.
    Scan(GuardScanArgs),
    /// Scan for secrets only.
    Secrets {
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        history: bool,
    },
    /// Build the dependency inventory and check OSV.
    Deps {
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        update_db: bool,
    },
    /// Scan staged changes.
    Diff,
    /// Manage the managed pre-commit hook block.
    Hook {
        #[command(subcommand)]
        command: HookCommand,
    },
    /// List configured custom rules.
    Rules,
    /// Write current open finding fingerprints as a baseline.
    Baseline {
        #[arg(long, default_value = ".trics-baseline.json")]
        output: String,
    },
}

#[derive(Debug, Clone, Args)]
pub struct GuardScanArgs {
    #[arg(default_value = ".")]
    pub path: String,
    #[arg(long)]
    pub staged: bool,
    /// Scan only changed files (working tree + staged).
    #[arg(long)]
    pub changed: bool,
    #[arg(long)]
    pub history: bool,
    #[arg(long)]
    pub offline: bool,
    #[arg(long)]
    pub update_db: bool,
    /// Skip OSV dependency queries.
    #[arg(long)]
    pub no_deps: bool,
    /// Blocking severity policy (critical, high, medium, low, info).
    #[arg(long)]
    pub fail_on: Option<String>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum HookCommand {
    Install,
    Uninstall,
    Status,
}

#[derive(Debug, Clone, Args)]
pub struct AnalyzeArgs {
    #[arg(default_value = ".")]
    pub path: String,
    #[arg(long)]
    pub atlas: bool,
    #[arg(long)]
    pub lens: bool,
    #[arg(long)]
    pub guard: bool,
    /// Limit change-focused work to `git` changed files.
    #[arg(long)]
    pub changed: bool,
    /// Full re-index and full scans.
    #[arg(long)]
    pub full: bool,
    #[arg(long)]
    pub offline: bool,
    #[arg(long)]
    pub update_db: bool,
    /// Include image layer analysis (more Docker calls).
    #[arg(long)]
    pub include_layers: bool,
    /// Skip image listing.
    #[arg(long)]
    pub no_images: bool,
    /// Do not query the OSV database.
    #[arg(long)]
    pub no_deps: bool,
    /// Write the report to a file (format inferred from content flags).
    #[arg(long)]
    pub output: Option<String>,
    #[arg(long)]
    pub fail_on: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct ReportArgs {
    /// Render a specific analysis run id (default: latest).
    #[arg(long)]
    pub run: Option<String>,
    #[arg(long)]
    pub output: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct WatchArgs {
    #[arg(default_value = ".")]
    pub path: String,
    #[arg(long)]
    pub atlas: bool,
    #[arg(long)]
    pub lens: bool,
    #[arg(long)]
    pub guard: bool,
    /// Run all engines (default when no engine flag is given).
    #[arg(long)]
    pub all: bool,
    /// Debounce window in milliseconds.
    #[arg(long)]
    pub debounce: Option<u64>,
}
