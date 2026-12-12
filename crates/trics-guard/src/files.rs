//! File selection and safe text loading for Guard.

use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use trics_core::config::Config;
use trics_core::errors::{TricsError, TricsResult};
use trics_integrations::GitRepo;

use crate::GuardOptions;

const MAX_SCAN_BYTES: u64 = 2 * 1024 * 1024;

pub struct ScannedFile {
    pub relative: String,
    pub absolute: PathBuf,
    pub content: String,
}

pub fn collect_files(
    root: &Path,
    config: &Config,
    options: &GuardOptions,
    git: Option<&GitRepo>,
) -> TricsResult<Vec<ScannedFile>> {
    let mut files = Vec::new();
    if let Some(changed) = &options.changed {
        for path in changed {
            if let Some(file) = load_relative(root, path)? {
                files.push(file);
            }
        }
        return Ok(files);
    }
    if options.staged {
        let Some(git) = git else {
            return Err(TricsError::Git(
                "--staged requires a Git repository".to_string(),
            ));
        };
        let staged = git.staged_files()?;
        for path in staged {
            let absolute = git.root.join(&path);
            let relative = absolute
                .strip_prefix(root)
                .map(|value| value.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| path.clone());
            if is_excluded(&relative, config) {
                continue;
            }
            if let Some(file) = read_file(root, &relative, &absolute)? {
                files.push(file);
            }
        }
        return Ok(files);
    }

    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false)
        .max_filesize(Some(MAX_SCAN_BYTES));
    for entry in builder.build().flatten() {
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let relative = match path.strip_prefix(root) {
            Ok(relative) => relative.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        if is_excluded(&relative, config) || !is_scannable(&relative) {
            continue;
        }
        if let Some(file) = read_file(root, &relative, path)? {
            files.push(file);
        }
    }
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(files)
}

fn load_relative(root: &Path, path: &str) -> TricsResult<Option<ScannedFile>> {
    let absolute = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        root.join(path.replace('\\', "/"))
    };
    let relative = absolute
        .strip_prefix(root)
        .map(|value| value.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.replace('\\', "/"));
    read_file(root, &relative, &absolute)
}

fn read_file(_root: &Path, relative: &str, absolute: &Path) -> TricsResult<Option<ScannedFile>> {
    let metadata = match std::fs::metadata(absolute) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.len() > MAX_SCAN_BYTES || !metadata.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(absolute)?;
    if bytes.iter().take(1024).any(|byte| *byte == 0) {
        return Ok(None);
    }
    Ok(Some(ScannedFile {
        relative: relative.to_string(),
        absolute: absolute.to_path_buf(),
        content: String::from_utf8_lossy(&bytes).into_owned(),
    }))
}

pub fn is_excluded(relative: &str, config: &Config) -> bool {
    const DEFAULT_DIRS: &[&str] = &[
        ".git",
        "target",
        "node_modules",
        "dist",
        "build",
        "out",
        ".next",
        "vendor",
        "venv",
        ".venv",
        "__pycache__",
        "coverage",
        ".trics",
        "backups",
        "reports",
    ];
    for component in relative.split('/') {
        if DEFAULT_DIRS.contains(&component) {
            return true;
        }
    }
    let patterns = config
        .guard
        .exclude
        .iter()
        .chain(config.atlas.exclude.iter());
    for pattern in patterns {
        let pattern = pattern.trim().trim_matches('/');
        if pattern.is_empty() {
            continue;
        }
        if let Ok(glob) = globset::Glob::new(pattern) {
            if glob.compile_matcher().is_match(relative) {
                return true;
            }
        }
        if relative == pattern || relative.starts_with(&format!("{pattern}/")) {
            return true;
        }
    }
    false
}

pub fn is_scannable(relative: &str) -> bool {
    let lower = relative.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name == "dockerfile"
        || name.starts_with("dockerfile.")
        || name.ends_with(".dockerfile")
        || name == "makefile"
        || name == "cmakelists.txt"
        || name == "gemfile"
        || name == "rakefile"
        || name == ".env"
        || name.ends_with(".env")
        || name.starts_with(".env.")
        || name == "cargo.lock"
        || name == "package-lock.json"
        || name == "yarn.lock"
        || name == "pnpm-lock.yaml"
        || name == "poetry.lock"
        || name == "pipfile.lock"
        || name == "go.sum"
        || name == "pom.xml"
        || name == "gradle.lockfile"
        || name == "composer.lock"
        || name == "packages.lock.json"
    {
        return true;
    }
    let extension = lower.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    matches!(
        extension,
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "java"
            | "go"
            | "c"
            | "h"
            | "cpp"
            | "cc"
            | "hpp"
            | "cs"
            | "php"
            | "html"
            | "htm"
            | "css"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "xml"
            | "env"
            | "ini"
            | "conf"
            | "properties"
            | "sh"
            | "bash"
            | "zsh"
            | "ps1"
            | "tf"
            | "tfvars"
            | "sql"
            | "md"
            | "txt"
            | "lock"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_are_safe() {
        let config = Config::default();
        assert!(is_excluded("node_modules/pkg/index.js", &config));
        assert!(is_excluded("src/generated/file.rs", &{
            let mut config = Config::default();
            config.guard.exclude.push("src/generated/**".into());
            config
        }));
        assert!(!is_excluded("src/main.rs", &config));
    }

    #[test]
    fn scannable_extensions() {
        assert!(is_scannable("Dockerfile"));
        assert!(is_scannable("src/app.ts"));
        assert!(!is_scannable("image.png"));
    }
}
