//! TRICS terminal dashboard. Reads persisted intelligence and can trigger a new
//! analysis in a worker thread; the UI thread never blocks on Docker or OSV.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::{Frame, Terminal};
use trics_core::config::Config;
use trics_core::models::{
    AnalysisRun, ContainerSnapshot, Finding, FindingStatus, FindingSuppression, ImageRecord,
    Project, ScanRun, Severity,
};
use trics_core::report::Report;
use trics_core::{Store, TricsResult};
use trics_engine::EngineOptions;
use trics_storage::SqliteStore;

const TABS: [&str; 9] = [
    "Overview", "Atlas", "Lens", "Guard", "Analysis", "Findings", "Projects", "History", "Settings",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview = 0,
    Atlas = 1,
    Lens = 2,
    Guard = 3,
    Analysis = 4,
    Findings = 5,
    Projects = 6,
    History = 7,
    Settings = 8,
}

impl Tab {
    fn from_index(index: usize) -> Self {
        match index {
            1 => Tab::Atlas,
            2 => Tab::Lens,
            3 => Tab::Guard,
            4 => Tab::Analysis,
            5 => Tab::Findings,
            6 => Tab::Projects,
            7 => Tab::History,
            8 => Tab::Settings,
            _ => Tab::Overview,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineFilter {
    All,
    Atlas,
    Lens,
    Guard,
}

impl EngineFilter {
    fn label(self) -> &'static str {
        match self {
            EngineFilter::All => "all",
            EngineFilter::Atlas => "atlas",
            EngineFilter::Lens => "lens",
            EngineFilter::Guard => "guard",
        }
    }
    fn next(self) -> Self {
        match self {
            EngineFilter::All => EngineFilter::Atlas,
            EngineFilter::Atlas => EngineFilter::Lens,
            EngineFilter::Lens => EngineFilter::Guard,
            EngineFilter::Guard => EngineFilter::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeverityFilter {
    All,
    Critical,
    High,
    Medium,
    Low,
}

impl SeverityFilter {
    fn label(self) -> &'static str {
        match self {
            SeverityFilter::All => "all",
            SeverityFilter::Critical => "critical",
            SeverityFilter::High => "high",
            SeverityFilter::Medium => "medium",
            SeverityFilter::Low => "low",
        }
    }
    fn next(self) -> Self {
        match self {
            SeverityFilter::All => SeverityFilter::Critical,
            SeverityFilter::Critical => SeverityFilter::High,
            SeverityFilter::High => SeverityFilter::Medium,
            SeverityFilter::Medium => SeverityFilter::Low,
            SeverityFilter::Low => SeverityFilter::All,
        }
    }
    fn matches(self, severity: Severity) -> bool {
        match self {
            SeverityFilter::All => true,
            SeverityFilter::Critical => severity == Severity::Critical,
            SeverityFilter::High => severity == Severity::High,
            SeverityFilter::Medium => severity == Severity::Medium,
            SeverityFilter::Low => severity == Severity::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaletteAction {
    Analyze,
    Refresh,
    Overview,
    Atlas,
    Lens,
    Guard,
    Analysis,
    Findings,
    Projects,
    History,
    Settings,
    Help,
    Quit,
}

impl PaletteAction {
    fn label(self) -> &'static str {
        match self {
            PaletteAction::Analyze => "Run unified analysis",
            PaletteAction::Refresh => "Refresh data",
            PaletteAction::Overview => "Go to Overview",
            PaletteAction::Atlas => "Go to Atlas",
            PaletteAction::Lens => "Go to Lens",
            PaletteAction::Guard => "Go to Guard",
            PaletteAction::Analysis => "Go to Analysis",
            PaletteAction::Findings => "Go to Findings",
            PaletteAction::Projects => "Go to Projects",
            PaletteAction::History => "Go to History",
            PaletteAction::Settings => "Go to Settings",
            PaletteAction::Help => "Show help",
            PaletteAction::Quit => "Quit TRICS",
        }
    }
    fn all() -> Vec<Self> {
        vec![
            Self::Analyze,
            Self::Refresh,
            Self::Overview,
            Self::Atlas,
            Self::Lens,
            Self::Guard,
            Self::Analysis,
            Self::Findings,
            Self::Projects,
            Self::History,
            Self::Settings,
            Self::Help,
            Self::Quit,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    None,
    Search,
    Suppress,
}

struct Job {
    receiver: Receiver<Result<(), String>>,
}

struct App {
    project: Project,
    config: Config,
    db_path: PathBuf,
    cache_dir: PathBuf,
    store: SqliteStore,
    tab: Tab,
    selected: usize,
    search: String,
    filter_mode: FilterMode,
    suppress_reason: String,
    status: String,
    findings: Vec<Finding>,
    files: Vec<trics_core::models::FileRecord>,
    symbols: Vec<trics_core::models::Symbol>,
    edges: Vec<trics_core::models::GraphEdge>,
    containers: Vec<ContainerSnapshot>,
    images: Vec<ImageRecord>,
    services: Vec<trics_core::models::ComposeService>,
    projects: Vec<Project>,
    analyses: Vec<AnalysisRun>,
    scans: Vec<ScanRun>,
    report: Option<Report>,
    severity_filter: SeverityFilter,
    engine_filter: EngineFilter,
    help: bool,
    palette: bool,
    palette_index: usize,
    detail: Option<Vec<String>>,
    job: Option<Job>,
    should_quit: bool,
}

impl App {
    fn new(
        project: Project,
        config: Config,
        db_path: PathBuf,
        cache_dir: PathBuf,
    ) -> TricsResult<Self> {
        let store = SqliteStore::open(&db_path)?;
        let mut app = Self {
            project,
            config,
            db_path,
            cache_dir,
            store,
            tab: Tab::Overview,
            selected: 0,
            search: String::new(),
            filter_mode: FilterMode::None,
            suppress_reason: String::new(),
            status: "ready".into(),
            findings: Vec::new(),
            files: Vec::new(),
            symbols: Vec::new(),
            edges: Vec::new(),
            containers: Vec::new(),
            images: Vec::new(),
            services: Vec::new(),
            projects: Vec::new(),
            analyses: Vec::new(),
            scans: Vec::new(),
            report: None,
            severity_filter: SeverityFilter::All,
            engine_filter: EngineFilter::All,
            help: false,
            palette: false,
            palette_index: 0,
            detail: None,
            job: None,
            should_quit: false,
        };
        app.reload();
        Ok(app)
    }

    fn reload(&mut self) {
        let project_id = self.project.id.clone();
        let result: TricsResult<()> = (|| {
            self.findings = self.store.list_findings(&project_id, &Default::default())?;
            self.findings.sort_by(|left, right| {
                right
                    .severity
                    .cmp(&left.severity)
                    .then_with(|| left.title.cmp(&right.title))
            });
            self.files = self.store.list_files(&project_id)?;
            self.symbols = self.store.list_symbols(&project_id)?;
            self.edges = self.store.list_edges(&project_id)?;
            self.containers = self.store.list_containers(&project_id)?;
            self.images = self.store.list_images(&project_id)?;
            self.services = self.store.list_compose_services(&project_id)?;
            self.projects = self.store.list_projects()?;
            self.analyses = self.store.list_analyses(&project_id, 20)?;
            self.scans = self.store.list_scans(&project_id, 20)?;
            self.report = self
                .analyses
                .iter()
                .find(|run| run.status == "completed" && !run.summary.is_null())
                .and_then(|run| serde_json::from_value(run.summary.clone()).ok());
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.clamp_selection();
            }
            Err(error) => self.status = format!("reload failed: {error}"),
        }
    }

    fn visible_findings(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|finding| {
                self.engine_filter == EngineFilter::All
                    || finding.engine.as_str() == self.engine_filter.label()
            })
            .filter(|finding| self.severity_filter.matches(finding.severity))
            .filter(|finding| {
                self.matches_search(&format!(
                    "{} {} {} {} {}",
                    finding.title,
                    finding.rule_id,
                    finding.file_path.clone().unwrap_or_default(),
                    finding.evidence,
                    finding.scope.clone().unwrap_or_default()
                ))
            })
            .collect()
    }

    fn matches_search(&self, text: &str) -> bool {
        self.search.is_empty()
            || text
                .to_ascii_lowercase()
                .contains(&self.search.to_ascii_lowercase())
    }

    fn clamp_selection(&mut self) {
        let len = match self.tab {
            Tab::Guard | Tab::Findings => self.visible_findings().len(),
            Tab::Lens => self.containers.len(),
            Tab::Projects => self.projects.len(),
            Tab::History => self.analyses.len() + self.scans.len(),
            Tab::Atlas => self.cycles_len() + self.files.len(),
            _ => 0,
        };
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    fn cycles_len(&self) -> usize {
        self.report
            .as_ref()
            .map(|report| report.atlas.cycles.len() + report.atlas.hotspots.len())
            .unwrap_or(0)
    }

    fn move_selection(&mut self, delta: isize) {
        let len = match self.tab {
            Tab::Guard | Tab::Findings => self.visible_findings().len(),
            Tab::Lens => self.containers.len(),
            Tab::Projects => self.projects.len(),
            Tab::History => self.analyses.len() + self.scans.len(),
            Tab::Atlas => self.cycles_len() + self.files.len(),
            _ => 0,
        };
        if len == 0 {
            return;
        }
        let current = self.selected.min(len - 1) as isize;
        self.selected = ((current + delta).rem_euclid(len as isize)) as usize;
    }

    fn set_tab(&mut self, tab: Tab) {
        if self.tab != tab {
            self.tab = tab;
            self.selected = 0;
        }
    }

    fn start_analysis(&mut self) {
        if self.job.is_some() {
            self.status = "analysis already running".into();
            return;
        }
        let project = self.project.clone();
        let config = self.config.clone();
        let db_path = self.db_path.clone();
        let cache_dir = self.cache_dir.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let outcome: Result<(), String> = (|| {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| error.to_string())?;
                let store = SqliteStore::open(&db_path).map_err(|error| error.to_string())?;
                let mut project = project;
                let options = EngineOptions {
                    changed_only: false,
                    include_layers: false,
                    include_images: true,
                    ..Default::default()
                };
                runtime
                    .block_on(trics_engine::analyze(
                        &mut project,
                        &config,
                        &store,
                        &options,
                        &cache_dir,
                    ))
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            })();
            let _ = sender.send(outcome);
        });
        self.job = Some(Job { receiver });
        self.status = "analysis started (Atlas + Lens + Guard)…".into();
    }

    fn poll_job(&mut self) {
        let Some(job) = &self.job else { return };
        match job.receiver.try_recv() {
            Ok(Ok(())) => {
                self.job = None;
                self.reload();
                self.status = "analysis complete — data refreshed".into();
            }
            Ok(Err(error)) => {
                self.job = None;
                self.status = format!("analysis failed: {error}");
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.job = None;
                self.status = "analysis worker stopped unexpectedly".into();
            }
        }
    }

    fn suppress_selected(&mut self) {
        let Some(finding) = self
            .visible_findings()
            .get(self.selected)
            .map(|finding| (*finding).clone())
        else {
            self.status = "no finding selected".into();
            return;
        };
        if self.suppress_reason.trim().is_empty() {
            self.status = "suppression requires a reason".into();
            return;
        }
        let suppression = FindingSuppression {
            project_id: self.project.id.clone(),
            fingerprint: finding.fingerprint.clone(),
            rule_id: finding.rule_id.clone(),
            reason: self.suppress_reason.trim().to_string(),
            created_at: trics_core::models::now(),
        };
        if let Err(error) = self.store.add_suppression(&suppression) {
            self.status = format!("suppression failed: {error}");
            return;
        }
        if let Err(error) = self
            .store
            .update_finding_status(&finding.id, FindingStatus::Suppressed)
        {
            self.status = format!("suppression saved but finding status failed: {error}");
            return;
        }
        self.suppress_reason.clear();
        self.filter_mode = FilterMode::None;
        self.reload();
        self.status = format!("finding suppressed: {}", finding.rule_id);
    }

    fn open_detail(&mut self) {
        match self.tab {
            Tab::Guard | Tab::Findings => {
                if let Some(finding) = self.visible_findings().get(self.selected) {
                    let mut lines = vec![
                        format!(
                            "{:?} / {:?}  {}",
                            finding.severity, finding.confidence, finding.rule_id
                        ),
                        String::new(),
                        finding.title.clone(),
                        finding.description.clone(),
                        String::new(),
                        format!(
                            "Location: {}",
                            finding.file_path.clone().unwrap_or_else(|| finding
                                .scope
                                .clone()
                                .unwrap_or_else(|| "project".into()))
                        ),
                        format!("Engine:   {}", finding.engine.as_str()),
                        format!("Status:   {:?}", finding.status),
                    ];
                    if !finding.evidence.is_empty() {
                        lines.push(String::new());
                        lines.push(format!("Evidence: {}", finding.evidence));
                    }
                    if !finding.remediation.is_empty() {
                        lines.push(String::new());
                        lines.push(format!("Remediation: {}", finding.remediation));
                    }
                    for reference in &finding.references {
                        lines.push(format!("Reference: {reference}"));
                    }
                    lines.push(String::new());
                    lines
                        .push("Esc closes. Press x while closed to suppress with a reason.".into());
                    self.detail = Some(lines);
                }
            }
            Tab::Lens => {
                if let Some(container) = self.containers.get(self.selected) {
                    let lines = vec![
                        format!("Container: {}", container.name),
                        format!("ID:        {}", container.id),
                        format!("Image:     {}", container.image),
                        format!("State:     {} / {}", container.state, container.status),
                        format!("CPU:       {:.2}%", container.cpu_percent),
                        format!(
                            "Memory:    {} / {}",
                            trics_lens::metrics::human_bytes(container.memory_used),
                            trics_lens::metrics::human_bytes(container.memory_limit)
                        ),
                        format!("Restarts:  {}", container.restarts),
                        format!(
                            "User:      {}",
                            container.user.as_deref().unwrap_or("unspecified")
                        ),
                        format!(
                            "Privileged:{}",
                            if container.privileged { "yes" } else { "no" }
                        ),
                        format!(
                            "Host net:  {}",
                            if container.host_network { "yes" } else { "no" }
                        ),
                        format!(
                            "Docker socket mounted: {}",
                            if container.docker_socket_mount {
                                "yes"
                            } else {
                                "no"
                            }
                        ),
                        format!(
                            "Capabilities: {}",
                            if container.cap_add.is_empty() {
                                "none added".into()
                            } else {
                                container.cap_add.join(", ")
                            }
                        ),
                        format!(
                            "Mounts:    {}",
                            if container.mounts.is_empty() {
                                "none".into()
                            } else {
                                container.mounts.join(", ")
                            }
                        ),
                        format!("Ports:     {}", container.ports.join(", ")),
                    ];
                    self.detail = Some(lines);
                }
            }
            _ => {
                self.status =
                    "Enter opens finding/container details on Guard, Findings or Lens".into()
            }
        }
    }

    fn execute_palette(&mut self, action: PaletteAction) {
        self.palette = false;
        match action {
            PaletteAction::Analyze => self.start_analysis(),
            PaletteAction::Refresh => {
                self.reload();
                self.status = "data refreshed".into();
            }
            PaletteAction::Overview => self.set_tab(Tab::Overview),
            PaletteAction::Atlas => self.set_tab(Tab::Atlas),
            PaletteAction::Lens => self.set_tab(Tab::Lens),
            PaletteAction::Guard => self.set_tab(Tab::Guard),
            PaletteAction::Analysis => self.set_tab(Tab::Analysis),
            PaletteAction::Findings => self.set_tab(Tab::Findings),
            PaletteAction::Projects => self.set_tab(Tab::Projects),
            PaletteAction::History => self.set_tab(Tab::History),
            PaletteAction::Settings => self.set_tab(Tab::Settings),
            PaletteAction::Help => self.help = true,
            PaletteAction::Quit => self.should_quit = true,
        }
    }
}

pub fn run(
    project: Project,
    config: Config,
    db_path: PathBuf,
    cache_dir: PathBuf,
) -> TricsResult<()> {
    let mut app = App::new(project, config, db_path, cache_dir)?;
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let result = event_loop(&mut terminal, &mut app);
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    match result {
        Ok(()) => Ok(()),
        Err(error) => Err(trics_core::errors::TricsError::Io(error)),
    }
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
) -> std::io::Result<()> {
    loop {
        app.poll_job();
        terminal.draw(|frame| draw(frame, app))?;
        if app.should_quit {
            return Ok(());
        }
        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    handle_key(app, key);
                }
            }
        }
    }
}

fn handle_key(app: &mut App, key: KeyEvent) {
    if app.help {
        app.help = false;
        return;
    }
    if app.detail.is_some() {
        if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
            app.detail = None;
        }
        return;
    }
    if app.palette {
        match key.code {
            KeyCode::Esc => app.palette = false,
            KeyCode::Up | KeyCode::Char('k') => {
                app.palette_index = app.palette_index.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.palette_index = (app.palette_index + 1).min(PaletteAction::all().len() - 1);
            }
            KeyCode::Enter => {
                let actions = PaletteAction::all();
                if let Some(action) = actions.get(app.palette_index).copied() {
                    app.execute_palette(action);
                }
            }
            _ => {}
        }
        return;
    }
    if app.filter_mode == FilterMode::Search {
        match key.code {
            KeyCode::Esc => {
                app.search.clear();
                app.filter_mode = FilterMode::None;
                app.selected = 0;
            }
            KeyCode::Enter => app.filter_mode = FilterMode::None,
            KeyCode::Backspace => {
                app.search.pop();
                app.selected = 0;
            }
            KeyCode::Char(ch) => {
                app.search.push(ch);
                app.selected = 0;
            }
            _ => {}
        }
        return;
    }
    if app.filter_mode == FilterMode::Suppress {
        match key.code {
            KeyCode::Esc => {
                app.filter_mode = FilterMode::None;
                app.suppress_reason.clear();
            }
            KeyCode::Enter => app.suppress_selected(),
            KeyCode::Backspace => {
                app.suppress_reason.pop();
            }
            KeyCode::Char(ch) => app.suppress_reason.push(ch),
            _ => {}
        }
        return;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('k') {
        app.palette = true;
        app.palette_index = 0;
        return;
    }
    match key.code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => app.help = true,
        KeyCode::Char('/') => app.filter_mode = FilterMode::Search,
        KeyCode::Char('r') => {
            app.reload();
            app.status = "data refreshed".into();
        }
        KeyCode::Char('a') => app.start_analysis(),
        KeyCode::Char('f') => {
            app.severity_filter = app.severity_filter.next();
            app.selected = 0;
        }
        KeyCode::Char('g') => {
            app.engine_filter = app.engine_filter.next();
            app.selected = 0;
        }
        KeyCode::Char('x') => {
            if matches!(app.tab, Tab::Guard | Tab::Findings) {
                app.filter_mode = FilterMode::Suppress;
                app.suppress_reason.clear();
                app.status = "suppression reason: type, Enter to save, Esc to cancel".into();
            }
        }
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
        KeyCode::Tab => {
            let next = (app.tab as usize + 1) % TABS.len();
            app.set_tab(Tab::from_index(next));
        }
        KeyCode::BackTab => {
            let previous = (app.tab as usize + TABS.len() - 1) % TABS.len();
            app.set_tab(Tab::from_index(previous));
        }
        KeyCode::Enter => app.open_detail(),
        KeyCode::Esc => {
            app.search.clear();
            app.filter_mode = FilterMode::None;
            app.selected = 0;
        }
        KeyCode::Char(ch) if ch.is_ascii_digit() => {
            let index = ch.to_digit(10).unwrap_or(1) as usize;
            if (1..=TABS.len()).contains(&index) {
                app.set_tab(Tab::from_index(index - 1));
            }
        }
        _ => {}
    }
}

fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(area);
    draw_header(frame, app, layout[0]);
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(if area.width >= 100 {
            [Constraint::Length(24), Constraint::Min(40)]
        } else {
            [Constraint::Length(18), Constraint::Min(30)]
        })
        .split(layout[1]);
    draw_sidebar(frame, app, body[0]);
    draw_main(frame, app, body[1]);
    draw_footer(frame, app, layout[2]);
    if app.help {
        draw_help(frame, area);
    }
    if app.palette {
        draw_palette(frame, app, area);
    }
    if let Some(lines) = &app.detail {
        draw_detail(frame, app, lines, area);
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let search = if app.filter_mode == FilterMode::Search {
        format!("/{}", app.search)
    } else if app.search.is_empty() {
        "/ search".to_string()
    } else {
        format!("/{}  (Esc clears)", app.search)
    };
    let title = Line::from(vec![
        Span::styled(
            " TRICS ",
            Style::new()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            app.project.name.clone(),
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            TABS[app.tab as usize].to_string(),
            Style::new().fg(Color::Gray),
        ),
        Span::raw("   "),
        Span::styled(search, Style::new().fg(Color::Yellow)),
        Span::raw("   "),
        Span::styled(
            if app.job.is_some() {
                "analysis running"
            } else {
                &app.status
            },
            Style::new().fg(if app.job.is_some() {
                Color::Yellow
            } else {
                Color::DarkGray
            }),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(title).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::new().fg(Color::DarkGray)),
        ),
        area,
    );
}

fn draw_sidebar(frame: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = TABS
        .iter()
        .enumerate()
        .map(|(index, label)| {
            let marker = if index == app.tab as usize {
                "▸"
            } else {
                " "
            };
            ListItem::new(Line::from(format!("{marker} {}. {label}", index + 1)))
        })
        .collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" Workspace "))
        .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .highlight_symbol(" ");
    let mut state = ListState::default();
    state.select(Some(app.tab as usize));
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_main(frame: &mut Frame, app: &App, area: Rect) {
    match app.tab {
        Tab::Overview => draw_overview(frame, app, area),
        Tab::Atlas => draw_atlas(frame, app, area),
        Tab::Lens => draw_lens(frame, app, area),
        Tab::Guard | Tab::Findings => draw_findings(frame, app, area),
        Tab::Analysis => draw_analysis(frame, app, area),
        Tab::Projects => draw_projects(frame, app, area),
        Tab::History => draw_history(frame, app, area),
        Tab::Settings => draw_settings(frame, app, area),
    }
}

fn block(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .border_style(Style::new().fg(Color::DarkGray))
}

fn draw_overview(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(4)])
        .split(area);
    let open: Vec<&Finding> = app
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .collect();
    let counts = severity_counts(&app.findings);
    let report = app.report.as_ref();
    let summary = vec![
        Line::from(vec![
            Span::styled("Files ", Style::new().fg(Color::DarkGray)),
            Span::styled(
                app.files.len().to_string(),
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled("Symbols ", Style::new().fg(Color::DarkGray)),
            Span::styled(
                app.symbols.len().to_string(),
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled("Edges ", Style::new().fg(Color::DarkGray)),
            Span::styled(
                app.edges.len().to_string(),
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled("Open findings ", Style::new().fg(Color::DarkGray)),
            Span::styled(
                open.len().to_string(),
                Style::new()
                    .fg(if counts[0] > 0 {
                        Color::Red
                    } else {
                        Color::Cyan
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Critical ", Style::new().fg(Color::Red)),
            Span::raw(counts[0].to_string()),
            Span::raw("   "),
            Span::styled("High ", Style::new().fg(Color::LightRed)),
            Span::raw(counts[1].to_string()),
            Span::raw("   "),
            Span::styled("Medium ", Style::new().fg(Color::Yellow)),
            Span::raw(counts[2].to_string()),
            Span::raw("   "),
            Span::styled("Low ", Style::new().fg(Color::Blue)),
            Span::raw(counts[3].to_string()),
        ]),
        Line::from(vec![
            Span::styled("Docker ", Style::new().fg(Color::DarkGray)),
            Span::raw(format!(
                "{} containers, {} images, {} Compose services{}",
                app.containers.len(),
                app.images.len(),
                app.services.len(),
                if app.containers.is_empty() {
                    " (no Docker snapshot; run analysis)"
                } else {
                    ""
                }
            )),
        ]),
        Line::from(vec![
            Span::styled("Risk ", Style::new().fg(Color::DarkGray)),
            Span::styled(
                report
                    .and_then(|report| report.risk.composite_index)
                    .map(|index| format!("{index:.1}/100 (heuristic)"))
                    .unwrap_or_else(|| "not analyzed yet".into()),
                Style::new().fg(Color::Magenta),
            ),
            Span::raw("   "),
            Span::styled("Last analysis ", Style::new().fg(Color::DarkGray)),
            Span::raw(
                app.analyses
                    .first()
                    .map(|run| {
                        format!(
                            "{} ({})",
                            run.started_at.format("%Y-%m-%d %H:%M"),
                            run.status
                        )
                    })
                    .unwrap_or_else(|| "never".into()),
            ),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(summary)
            .block(block("Project intelligence"))
            .wrap(Wrap { trim: false }),
        chunks[0],
    );

    let mut lines: Vec<Line> = Vec::new();
    if let Some(report) = report {
        if let Some(impact) = &report.atlas.impact {
            lines.push(Line::from(format!(
                "Churn: {} changed, {} direct dependents, {} transitive, {} suggested tests",
                report.changed_files.len(),
                impact.direct_dependents.len(),
                impact.transitive_dependents.len(),
                impact.affected_tests.len()
            )));
            for file in impact.affected_tests.iter().take(6) {
                lines.push(Line::from(format!("  test: {file}")));
            }
        }
        for action in report.actions.iter().take(6) {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("[{}] ", action.priority),
                    Style::new().fg(Color::Yellow),
                ),
                Span::raw(action.title.clone()),
            ]));
        }
        if !report.limitations.is_empty() {
            lines.push(Line::from(""));
            for limitation in report.limitations.iter().take(4) {
                lines.push(Line::from(Span::styled(
                    format!("note: {limitation}"),
                    Style::new().fg(Color::DarkGray),
                )));
            }
        }
    } else {
        lines.push(Line::from("No analysis report yet."));
        lines.push(Line::from("Press a to run Atlas + Lens + Guard. Docker and OSV are optional; their absence is reported."));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("Signals and actions"))
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn severity_counts(findings: &[Finding]) -> [usize; 5] {
    let mut counts = [0usize; 5];
    for finding in findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
    {
        counts[match finding.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Informational => 4,
        }] += 1;
    }
    counts
}

fn draw_atlas(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(4)])
        .split(area);
    let report = app.report.as_ref();
    let cycles = report.map(|report| report.atlas.cycles.len()).unwrap_or(0);
    let violations = report
        .map(|report| report.atlas.violations.len())
        .unwrap_or(0);
    let hotspots = report
        .map(|report| report.atlas.hotspots.len())
        .unwrap_or(0);
    let dead = report
        .map(|report| report.atlas.dead_code.len())
        .unwrap_or(0);
    let summary = vec![
        Line::from(format!("Files {}   Parsed {}   Symbols {}   Edges {}", app.files.len(), report.map(|r| r.atlas.parsed_files).unwrap_or(0), app.symbols.len(), app.edges.len())),
        Line::from(vec![
            Span::styled("Cycles ", Style::new().fg(Color::Yellow)),
            Span::raw(cycles.to_string()),
            Span::raw("   "),
            Span::styled("Architecture violations ", Style::new().fg(Color::LightRed)),
            Span::raw(violations.to_string()),
            Span::raw("   "),
            Span::styled("Hotspots ", Style::new().fg(Color::Cyan)),
            Span::raw(hotspots.to_string()),
            Span::raw("   "),
            Span::styled("Dead-code candidates ", Style::new().fg(Color::DarkGray)),
            Span::raw(dead.to_string()),
        ]),
        Line::from("Call/import edges are heuristic where the parser cannot resolve semantics; confidence is reported per edge in JSON exports."),
    ];
    frame.render_widget(
        Paragraph::new(summary)
            .block(block("Atlas"))
            .wrap(Wrap { trim: false }),
        chunks[0],
    );

    let mut items = Vec::new();
    if let Some(report) = report {
        for cycle in report.atlas.cycles.iter().take(10) {
            items.push(ListItem::new(Line::from(Span::styled(
                format!("cycle {:?}: {}", cycle.severity, cycle.files.join(" -> ")),
                Style::new().fg(severity_color(cycle.severity)),
            ))));
        }
        for hotspot in report.atlas.hotspots.iter().take(15) {
            items.push(ListItem::new(Line::from(format!(
                "hotspot {:.1}  {}  ({} direct, {} transitive)",
                hotspot.score, hotspot.path, hotspot.in_degree, hotspot.transitive_dependents
            ))));
        }
    }
    for file in app.files.iter().take(200) {
        if app.matches_search(&file.path) {
            items.push(ListItem::new(Line::from(format!(
                "file [{}] {}",
                file.language.as_str(),
                file.path
            ))));
        }
    }
    if items.is_empty() {
        items.push(ListItem::new("No Atlas data. Press a to analyze."));
    }
    let mut state = ListState::default();
    state.select(Some(app.selected.min(items.len().saturating_sub(1))));
    let list = List::new(items)
        .block(block("Components"))
        .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, chunks[1], &mut state);
}

fn draw_lens(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(6)])
        .split(area);
    let header = Row::new(vec!["NAME", "STATE", "CPU%", "MEMORY", "RESTARTS", "PORTS"]).style(
        Style::new()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    let rows: Vec<Row> = app
        .containers
        .iter()
        .filter(|container| app.matches_search(&format!("{} {}", container.name, container.image)))
        .map(|container| {
            Row::new(vec![
                Cell::from(container.name.clone()),
                Cell::from(container.state.clone()).style(Style::new().fg(
                    if container.state == "running" {
                        Color::Green
                    } else {
                        Color::DarkGray
                    },
                )),
                Cell::from(format!("{:.2}", container.cpu_percent)),
                Cell::from(format!(
                    "{} / {}",
                    trics_lens::metrics::human_bytes(container.memory_used),
                    trics_lens::metrics::human_bytes(container.memory_limit)
                )),
                Cell::from(container.restarts.to_string()),
                Cell::from(container.ports.join(",")),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(10),
            Constraint::Length(7),
            Constraint::Length(22),
            Constraint::Length(9),
            Constraint::Min(15),
        ],
    )
    .header(header)
    .block(block("Containers (Enter: details)"))
    .row_highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸ ");
    let mut state = TableState::default();
    state.select(Some(
        app.selected.min(app.containers.len().saturating_sub(1)),
    ));
    frame.render_stateful_widget(table, chunks[0], &mut state);

    let mut lines = vec![Line::from(format!(
        "Images {}   Compose services {}   {}",
        app.images.len(),
        app.services.len(),
        app.report
            .as_ref()
            .map(|report| format!(
                "Docker available: {}   Anomalies: {}",
                report.lens.available,
                report.lens.anomalies.len()
            ))
            .unwrap_or_else(|| "No Lens report yet".into())
    ))];
    if let Some(report) = &app.report {
        for anomaly in report.lens.anomalies.iter().take(3) {
            lines.push(Line::from(Span::styled(
                format!(
                    "{:?} {} — {}",
                    anomaly.severity, anomaly.container, anomaly.detail
                ),
                Style::new().fg(severity_color(anomaly.severity)),
            )));
        }
        if !report.lens.available {
            lines.push(Line::from(Span::styled(
                "Docker daemon unavailable: no live metrics. Compose configuration is still analyzable by Guard.",
                Style::new().fg(Color::Yellow),
            )));
        }
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("Lens summary"))
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn draw_findings(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Min(4)])
        .split(area);
    let findings = app.visible_findings();
    let header = Row::new(vec!["SEV", "CONF", "ENGINE", "RULE", "TITLE", "LOCATION"]).style(
        Style::new()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    let rows: Vec<Row> = findings
        .iter()
        .take(200)
        .map(|finding| {
            Row::new(vec![
                Cell::from(finding.severity.as_str().to_uppercase())
                    .style(Style::new().fg(severity_color(finding.severity))),
                Cell::from(finding.confidence.as_str().to_string()),
                Cell::from(finding.engine.as_str().to_string()),
                Cell::from(finding.rule_id.clone()),
                Cell::from(finding.title.clone()),
                Cell::from(
                    finding
                        .file_path
                        .clone()
                        .unwrap_or_else(|| finding.scope.clone().unwrap_or_else(|| "-".into())),
                ),
            ])
        })
        .collect();
    let title = format!(
        "Findings — engine:{} severity:{} {}",
        app.engine_filter.label(),
        app.severity_filter.label(),
        if app.search.is_empty() {
            String::new()
        } else {
            format!("search:'{}'", app.search)
        }
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(24),
            Constraint::Min(25),
            Constraint::Min(18),
        ],
    )
    .header(header)
    .block(block(&title))
    .row_highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸ ");
    let mut state = TableState::default();
    state.select(Some(app.selected.min(findings.len().saturating_sub(1))));
    frame.render_stateful_widget(table, chunks[0], &mut state);

    let detail = if let Some(finding) = findings.get(app.selected) {
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    format!("{:?} / {:?}", finding.severity, finding.confidence),
                    Style::new()
                        .fg(severity_color(finding.severity))
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(finding.rule_id.clone(), Style::new().fg(Color::Cyan)),
            ]),
            Line::from(finding.title.clone()),
        ];
        if !finding.evidence.is_empty() {
            lines.push(Line::from(format!("evidence: {}", finding.evidence)));
        }
        if !finding.remediation.is_empty() {
            lines.push(Line::from(format!("fix: {}", finding.remediation)));
        }
        lines.push(Line::from(Span::styled(
            "Enter: full detail   x: suppress with reason   f: severity filter   g: engine filter",
            Style::new().fg(Color::DarkGray),
        )));
        lines
    } else {
        vec![Line::from("No findings match the current filters.")]
    };
    frame.render_widget(
        Paragraph::new(detail)
            .block(block("Selected finding"))
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn draw_analysis(frame: &mut Frame, app: &App, area: Rect) {
    let Some(report) = &app.report else {
        frame.render_widget(
            Paragraph::new("No completed analysis report. Press a to run one.")
                .block(block("Analysis")),
            area,
        );
        return;
    };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(9), Constraint::Min(5)])
        .split(area);
    let mut risk = vec![Line::from(report.risk.explanation.clone())];
    for component in &report.risk.components {
        risk.push(Line::from(format!(
            "{:<28} raw {:>5.1} x {:>4.1} = {:>6.1}",
            component.name, component.raw, component.weight, component.contribution
        )));
    }
    frame.render_widget(
        Paragraph::new(risk)
            .block(block("Risk (heuristic)"))
            .wrap(Wrap { trim: false }),
        chunks[0],
    );

    let mut lines = Vec::new();
    if !report.correlations.is_empty() {
        lines.push(Line::from(Span::styled(
            "Cross-engine correlations",
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        for correlation in report.correlations.iter().take(8) {
            lines.push(Line::from(format!(
                "[{}] {}",
                correlation.kind, correlation.title
            )));
            for evidence in correlation.evidence.iter().take(2) {
                lines.push(Line::from(Span::styled(
                    format!("   {evidence}"),
                    Style::new().fg(Color::DarkGray),
                )));
            }
        }
        lines.push(Line::from(""));
    }
    if !report.actions.is_empty() {
        lines.push(Line::from(Span::styled(
            "Recommended actions",
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )));
        for action in report.actions.iter().take(8) {
            lines.push(Line::from(format!(
                "[{}] {} — {}",
                action.priority, action.title, action.detail
            )));
        }
        lines.push(Line::from(""));
    }
    if !report.engine_errors.is_empty() {
        lines.push(Line::from(Span::styled(
            "Engine errors",
            Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
        for error in &report.engine_errors {
            lines.push(Line::from(format!("{}: {}", error.engine, error.message)));
        }
    }
    if !report.limitations.is_empty() {
        lines.push(Line::from(Span::styled(
            "Limitations",
            Style::new()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )));
        for limitation in &report.limitations {
            lines.push(Line::from(format!("- {limitation}")));
        }
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("Correlation, actions and limitations"))
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn draw_projects(frame: &mut Frame, app: &App, area: Rect) {
    let header = Row::new(vec!["NAME", "ROOT", "LAST INDEXED"]).style(
        Style::new()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    let rows: Vec<Row> = app
        .projects
        .iter()
        .filter(|project| app.matches_search(&format!("{} {}", project.name, project.root)))
        .map(|project| {
            Row::new(vec![
                Cell::from(project.name.clone()),
                Cell::from(project.root.clone()),
                Cell::from(
                    project
                        .last_indexed_at
                        .map(|value| value.format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_else(|| "never".into()),
                ),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Min(30),
            Constraint::Length(18),
        ],
    )
    .header(header)
    .block(block("Projects in this database"))
    .row_highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸ ");
    let mut state = TableState::default();
    state.select(Some(app.selected.min(app.projects.len().saturating_sub(1))));
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_history(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "Analysis runs",
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    for analysis in &app.analyses {
        lines.push(Line::from(format!(
            "{}  {:<10} {}  findings summary {}",
            analysis.started_at.format("%Y-%m-%d %H:%M"),
            analysis.status,
            analysis.mode,
            analysis
                .summary
                .get("risk")
                .and_then(|risk| risk.get("composite_index"))
                .and_then(|value| value.as_f64())
                .map(|value| format!("{value:.1}/100"))
                .unwrap_or_else(|| "-".into())
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Scans",
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    for scan in &app.scans {
        lines.push(Line::from(format!(
            "{}  {:<9} {:<7} {} finding(s)",
            scan.started_at.format("%Y-%m-%d %H:%M"),
            scan.engine.as_str(),
            scan.status,
            scan.finding_count
        )));
    }
    if lines.len() <= 4 {
        lines.push(Line::from("No history yet."));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("History"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_settings(frame: &mut Frame, app: &App, area: Rect) {
    let lines = vec![
        Line::from(format!("Project:   {} ({})", app.project.name, app.project.root)),
        Line::from(format!("Database:  {}", app.db_path.display())),
        Line::from(format!("Cache:     {}", app.cache_dir.display())),
        Line::from(format!("Atlas:     enabled={} exclude={:?}", app.config.atlas.enabled, app.config.atlas.exclude)),
        Line::from(format!("Lens:      enabled={} context={} interval={}s", app.config.lens.enabled, app.config.lens.docker_context.clone().unwrap_or_else(|| "default".into()), app.config.lens.metrics_interval_seconds)),
        Line::from(format!("Guard:     enabled={} fail_on={:?} secrets={} deps={} docker={} iac={}", app.config.guard.enabled, app.config.guard.fail_on, app.config.guard.scan_secrets, app.config.guard.scan_dependencies, app.config.guard.scan_docker, app.config.guard.scan_iac)),
        Line::from(format!("OSV:       enabled={} offline={} ttl={}h", app.config.guard.osv.enabled, app.config.guard.osv.offline, app.config.guard.osv.cache_ttl_hours)),
        Line::from(format!("Analysis:  correlate={} watch_debounce={}ms", app.config.analysis.correlate_engines, app.config.analysis.watch_debounce_ms)),
        Line::from(""),
        Line::from(Span::styled("Configuration is read-only here; edit .trics.toml or the global config file. TRICS never overwrites it.", Style::new().fg(Color::DarkGray))),
        Line::from(Span::styled("Safety: analysis never executes project code, never mutates Docker, and never writes source files.", Style::new().fg(Color::DarkGray))),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("Settings"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    let mode = match app.filter_mode {
        FilterMode::Search => format!("SEARCH: {} (Enter/Esc)", app.search),
        FilterMode::Suppress => format!("SUPPRESS REASON: {} (Enter saves, Esc cancels)", app.suppress_reason),
        FilterMode::None => "q quit  ? help  Ctrl+K palette  / search  1-9 tabs  a analyze  r refresh  Enter detail  f severity  g engine  x suppress".into(),
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            mode,
            Style::new().fg(Color::DarkGray),
        )))
        .block(
            Block::default()
                .borders(Borders::TOP)
                .border_style(Style::new().fg(Color::DarkGray)),
        ),
        area,
    );
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let popup = centered(area, 74, 20);
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from(Span::styled(
            "TRICS keyboard",
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("1-9          switch workspace section"),
        Line::from("Tab/BackTab  cycle sections"),
        Line::from("Up/Down, j/k select item"),
        Line::from("/            search current lists"),
        Line::from("Enter        open finding/container detail"),
        Line::from("a            run Atlas + Lens + Guard analysis"),
        Line::from("r            reload persisted data"),
        Line::from("f            cycle severity filter"),
        Line::from("g            cycle engine filter (Findings)"),
        Line::from("x            suppress selected finding with a reason"),
        Line::from("Ctrl+K       command palette"),
        Line::from("?            this help"),
        Line::from("q            quit"),
        Line::from(""),
        Line::from("Analysis never executes project code or changes Docker/source files."),
        Line::from("Press any key to close."),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(" Help "))
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn draw_palette(frame: &mut Frame, app: &App, area: Rect) {
    let popup = centered(area, 58, 18);
    frame.render_widget(Clear, popup);
    let items: Vec<ListItem> = PaletteAction::all()
        .iter()
        .map(|action| ListItem::new(action.label()))
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Command palette "),
        )
        .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");
    let mut state = ListState::default();
    state.select(Some(app.palette_index));
    frame.render_stateful_widget(list, popup, &mut state);
}

fn draw_detail(frame: &mut Frame, app: &App, lines: &[String], area: Rect) {
    let popup = centered(
        area,
        90.min(area.width.saturating_sub(4)),
        area.height.saturating_sub(4),
    );
    frame.render_widget(Clear, popup);
    let text: Vec<Line> = lines.iter().map(|line| Line::from(line.clone())).collect();
    frame.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" {} ", app.status)),
            )
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + (area.width.saturating_sub(width)) / 2,
        area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    )
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Critical => Color::Red,
        Severity::High => Color::LightRed,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Blue,
        Severity::Informational => Color::DarkGray,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{now, Confidence, Engine, Project, Severity};

    fn setup(findings: Vec<Finding>) -> App {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("trics.db");
        let store = SqliteStore::open(&db).unwrap();
        let project = Project {
            id: "p".into(),
            name: "tui".into(),
            root: dir.path().to_string_lossy().to_string(),
            description: String::new(),
            created_at: now(),
            updated_at: now(),
            last_indexed_at: None,
            last_analysis_at: None,
        };
        store.insert_project(&project).unwrap();
        store.upsert_findings(&findings).unwrap();
        App::new(project, Config::default(), db, dir.path().join("cache")).unwrap()
    }

    fn finding(rule: &str, engine: Engine, severity: Severity) -> Finding {
        let mut finding = Finding::new(
            "p",
            engine,
            rule,
            format!("title {rule}"),
            severity,
            Confidence::High,
        )
        .with_location("src/auth.rs", 4)
        .with_evidence(format!("evidence {rule}"));
        finding.fingerprint();
        finding
    }

    #[test]
    fn filtering_by_engine_and_severity() {
        let mut app = setup(vec![
            finding("SECRET", Engine::Guard, Severity::High),
            finding("DOCKER", Engine::Lens, Severity::Medium),
            finding("ARCH", Engine::Atlas, Severity::Critical),
        ]);
        assert_eq!(app.visible_findings().len(), 3);
        app.engine_filter = EngineFilter::Guard;
        assert_eq!(app.visible_findings().len(), 1);
        assert_eq!(app.visible_findings()[0].rule_id, "SECRET");
        app.engine_filter = EngineFilter::All;
        app.severity_filter = SeverityFilter::Medium;
        assert_eq!(app.visible_findings().len(), 1);
        assert_eq!(app.visible_findings()[0].rule_id, "DOCKER");
        app.search = "secret".into();
        app.severity_filter = SeverityFilter::All;
        assert_eq!(app.visible_findings().len(), 1);
        app.search = "nothing".into();
        assert!(app.visible_findings().is_empty());
    }

    #[test]
    fn suppression_requires_reason_and_persists_status() {
        let mut app = setup(vec![
            finding("A", Engine::Guard, Severity::Critical),
            finding("B", Engine::Guard, Severity::Low),
        ]);
        app.selected = 0;
        app.suppress_reason.clear();
        app.suppress_selected();
        let stored = app.store.list_findings("p", &Default::default()).unwrap();
        assert!(stored
            .iter()
            .all(|finding| finding.status == FindingStatus::Open));

        app.suppress_reason = "false positive, verified by owner".into();
        app.suppress_selected();
        let stored = app.store.list_findings("p", &Default::default()).unwrap();
        let suppressed: Vec<&Finding> = stored
            .iter()
            .filter(|finding| finding.status == FindingStatus::Suppressed)
            .collect();
        assert_eq!(suppressed.len(), 1);
        assert_eq!(
            suppressed[0].suppression_reason.as_deref(),
            Some("false positive, verified by owner")
        );
    }

    #[test]
    fn dashboard_renders_real_state_in_a_test_terminal() {
        let mut app = setup(vec![finding("SECRET", Engine::Guard, Severity::High)]);
        app.tab = Tab::Findings;
        let backend = ratatui::backend::TestBackend::new(120, 36);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let buffer = terminal.backend().buffer();
        let text: String = buffer.content().iter().map(|cell| cell.symbol()).collect();
        assert!(text.contains("TRICS"));
        assert!(text.contains("Overview"));
        assert!(text.contains("SECRET"));
        assert!(text.contains("Findings"));
    }

    #[test]
    fn severity_counts_ignore_suppressed_findings() {
        let mut app = setup(vec![
            finding("A", Engine::Guard, Severity::Critical),
            finding("B", Engine::Guard, Severity::Low),
        ]);
        app.selected = 0;
        app.suppress_reason = "accepted".into();
        app.suppress_selected();
        let counts = severity_counts(&app.findings);
        assert_eq!(counts[0], 0);
        assert_eq!(counts[3], 1);
    }
}
