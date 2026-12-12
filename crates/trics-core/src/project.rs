//! Project root discovery.

use std::path::{Path, PathBuf};

use crate::errors::{TricsError, TricsResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRoot {
    pub root: PathBuf,
    pub name: String,
    pub git_root: Option<PathBuf>,
    pub config_path: PathBuf,
}

impl ProjectRoot {
    pub fn root_string(&self) -> String {
        normalize_path(&self.root)
    }
}

/// Walk upwards from `start` looking for `.trics.toml` or `.git`.
/// The nearest marker wins; a directory without any marker is its own project.
pub fn discover_project(start: impl AsRef<Path>) -> TricsResult<ProjectRoot> {
    let start = start.as_ref();
    let canonical = std::fs::canonicalize(start).map_err(|error| {
        TricsError::invalid(format!("cannot access {}: {error}", start.display()))
    })?;
    if !canonical.is_dir() {
        return Err(TricsError::invalid(format!(
            "{} is not a directory",
            canonical.display()
        )));
    }

    let mut cursor = canonical.clone();
    let mut marker: Option<PathBuf> = None;
    loop {
        if cursor.join(".trics.toml").is_file() || cursor.join(".git").exists() {
            marker = Some(cursor.clone());
            break;
        }
        if !cursor.pop() {
            break;
        }
    }
    let root = marker.unwrap_or(canonical);
    let git_root = find_git_root(&root);
    let config_path = root.join(".trics.toml");
    let name = config_name(&config_path)
        .or_else(|| {
            root.file_name()
                .and_then(|name| name.to_str())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "project".to_string());
    Ok(ProjectRoot {
        root,
        name,
        git_root,
        config_path,
    })
}

fn find_git_root(root: &Path) -> Option<PathBuf> {
    if root.join(".git").exists() {
        return Some(root.to_path_buf());
    }
    let mut cursor = root.to_path_buf();
    while cursor.pop() {
        if cursor.join(".git").exists() {
            return Some(cursor);
        }
    }
    None
}

fn config_name(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    value
        .get("project")?
        .get("name")?
        .as_str()
        .map(ToString::to_string)
}

/// Slash-normalized absolute path (used as a stable project key).
pub fn normalize_path(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    let trimmed = text.trim_end_matches('/').to_string();
    if cfg!(windows) {
        trimmed.to_lowercase()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_git_root_from_nested_directory() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join(".git")).unwrap();
        std::fs::create_dir_all(temp.path().join("src/deep")).unwrap();
        let project = discover_project(temp.path().join("src/deep")).unwrap();
        assert_eq!(project.root, std::fs::canonicalize(temp.path()).unwrap());
        assert!(project.git_root.is_some());
    }

    #[test]
    fn reads_project_name_from_config() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join(".trics.toml"),
            "[project]\nname = \"techverse\"\n",
        )
        .unwrap();
        let project = discover_project(temp.path()).unwrap();
        assert_eq!(project.name, "techverse");
    }
}
