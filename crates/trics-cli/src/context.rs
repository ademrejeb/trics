//! Project/configuration/database context shared by commands.

use std::path::{Path, PathBuf};

use trics_core::config::Config;
use trics_core::errors::{TricsError, TricsResult};
use trics_core::models::{now, Project};
use trics_core::project::{discover_project, ProjectRoot};
use trics_core::{Paths, Store as _};
use trics_integrations::GitRepo;
use trics_storage::SqliteStore;

pub struct Context {
    pub paths: Paths,
    pub store: SqliteStore,
    pub root: ProjectRoot,
    pub config: Config,
    pub project: Project,
    pub git: Option<GitRepo>,
}

impl Context {
    pub fn load(path: impl AsRef<Path>, create_project: bool) -> TricsResult<Self> {
        let paths = Paths::resolve()?;
        paths.ensure()?;
        let root = discover_project(path)?;
        let store = SqliteStore::open(&paths.db_path)?;
        let base = Config::load_file(&paths.config_path)?;
        let config = load_effective_config(&base, &root)?;
        let root_key = root.root_string();
        let existing = store.find_project_by_root(&root_key)?;
        let mut project = match existing {
            Some(project) => project,
            None if create_project => {
                let project = Project {
                    id: uuid::Uuid::new_v4().to_string(),
                    name: config
                        .project
                        .name
                        .clone()
                        .unwrap_or_else(|| root.name.clone()),
                    root: root_key,
                    description: config.project.description.clone().unwrap_or_default(),
                    created_at: now(),
                    updated_at: now(),
                    last_indexed_at: None,
                    last_analysis_at: None,
                };
                store.insert_project(&project)?;
                project
            }
            None => {
                return Err(TricsError::invalid(format!(
                    "project {} is not initialized in this database; run `trics init` first",
                    root.root.display()
                )));
            }
        };
        if let Some(name) = &config.project.name {
            if project.name != *name {
                project.name = name.clone();
                project.updated_at = now();
                store.update_project(&project)?;
            }
        }
        let git = GitRepo::discover(&root.root);
        Ok(Self {
            paths,
            store,
            root,
            config,
            project,
            git,
        })
    }

    pub fn git_changed(&self) -> Vec<String> {
        self.git
            .as_ref()
            .and_then(|git| git.changed_files().ok())
            .map(|changed| changed.all())
            .unwrap_or_default()
    }

    pub fn project_config_path(&self) -> PathBuf {
        self.root.root.join(".trics.toml")
    }
}

pub fn load_effective_config(base: &Config, root: &ProjectRoot) -> TricsResult<Config> {
    let path = root.root.join(".trics.toml");
    if !path.is_file() {
        return Ok(base.clone());
    }
    let text = std::fs::read_to_string(&path)?;
    Config::merged(base, &text, &path)
}

pub fn write_minimal_project_config(root: &ProjectRoot) -> TricsResult<bool> {
    let path = root.root.join(".trics.toml");
    if path.exists() {
        return Ok(false);
    }
    let name = root.name.replace('"', "");
    let content = format!(
        "[project]\nname = \"{name}\"\ndescription = \"\"\n\n[atlas]\nenabled = true\n\n[lens]\nenabled = true\n\n[guard]\nenabled = true\n"
    );
    std::fs::write(&path, content)?;
    Ok(true)
}
