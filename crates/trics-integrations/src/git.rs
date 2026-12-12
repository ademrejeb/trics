//! Safe Git command wrappers.

use std::path::{Path, PathBuf};
use std::process::Command;

use trics_core::errors::{TricsError, TricsResult};

#[derive(Debug, Clone)]
pub struct GitRepo {
    pub root: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct ChangedFiles {
    pub staged: Vec<String>,
    pub unstaged: Vec<String>,
    pub untracked: Vec<String>,
}

impl ChangedFiles {
    pub fn all(&self) -> Vec<String> {
        let mut files: Vec<String> = self
            .staged
            .iter()
            .chain(self.unstaged.iter())
            .chain(self.untracked.iter())
            .cloned()
            .collect();
        files.sort();
        files.dedup();
        files
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeMode {
    WorkingTree,
    Staged,
}

impl GitRepo {
    pub fn discover(path: impl AsRef<Path>) -> Option<Self> {
        let path = path.as_ref();
        let output = Command::new("git")
            .arg("-C")
            .arg(path)
            .args(["rev-parse", "--show-toplevel"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let root = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if root.is_empty() {
            None
        } else {
            Some(Self {
                root: PathBuf::from(root),
            })
        }
    }

    fn run(&self, args: &[&str]) -> TricsResult<String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|error| TricsError::Git(format!("cannot run git: {error}")))?;
        if !output.status.success() {
            return Err(TricsError::Git(format!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    pub fn branch(&self) -> String {
        self.run(&["rev-parse", "--abbrev-ref", "HEAD"])
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string())
    }

    pub fn head_short(&self) -> String {
        self.run(&["rev-parse", "--short", "HEAD"])
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string())
    }

    pub fn changed_files(&self) -> TricsResult<ChangedFiles> {
        let output = self.run(&["status", "--porcelain=v1", "-z"])?;
        let mut changes = ChangedFiles::default();
        let mut parts = output.split('\0').filter(|part| !part.is_empty());
        while let Some(entry) = parts.next() {
            if entry.len() < 3 {
                continue;
            }
            let code = &entry[..2];
            let path = entry[3..].to_string();
            if code == "??" {
                changes.untracked.push(path);
                continue;
            }
            if code.starts_with('R') || code.starts_with('C') {
                let _ = parts.next();
            }
            let staged = !code.starts_with(' ') && !code.starts_with('?');
            let unstaged = !code.ends_with(' ') && !code.starts_with('?');
            if staged {
                changes.staged.push(path.clone());
            }
            if unstaged {
                changes.unstaged.push(path);
            }
        }
        Ok(changes)
    }

    pub fn staged_files(&self) -> TricsResult<Vec<String>> {
        let output = self.run(&["diff", "--cached", "--name-only", "-z"])?;
        Ok(output
            .split('\0')
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .collect())
    }

    pub fn files_in_commit(&self, rev: &str) -> TricsResult<Vec<String>> {
        let output = self.run(&["diff-tree", "--no-commit-id", "--name-only", "-r", rev])?;
        Ok(output
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.trim().to_string())
            .collect())
    }

    pub fn diff_between(&self, base: &str, head: &str) -> TricsResult<Vec<String>> {
        let output = self.run(&["diff", "--name-only", "-z", base, head])?;
        Ok(output
            .split('\0')
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .collect())
    }

    pub fn last_commits(&self, count: usize) -> TricsResult<Vec<String>> {
        let output = self.run(&["log", "--format=%H", "-n", &count.to_string()])?;
        Ok(output
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect())
    }

    /// Number of commits touching a path, used as a change-frequency metric.
    pub fn change_frequency(&self, path: &str) -> u32 {
        self.run(&["rev-list", "--count", "HEAD", "--", path])
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0)
    }

    pub fn diff_text_for_commit(&self, rev: &str) -> TricsResult<String> {
        self.run(&["show", "--format=", "--no-ext-diff", rev])
    }

    pub fn diff_staged_text(&self) -> TricsResult<String> {
        self.run(&["diff", "--cached", "--no-ext-diff"])
    }

    /// Convert a repo-relative path into a root-relative path for TRICS.
    pub fn project_relative(&self, path: &str) -> String {
        let root = self.root.to_string_lossy().replace('\\', "/");
        let trimmed = root.trim_end_matches('/');
        let absolute = format!("{}/{}", trimmed, path.trim_start_matches('/'));
        absolute.replace('\\', "/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_repo() -> GitRepo {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        Command::new("git")
            .arg("-C")
            .arg(&path)
            .args(["init", "-q"])
            .output()
            .unwrap();
        Command::new("git")
            .arg("-C")
            .arg(&path)
            .args(["config", "user.email", "test@example.com"])
            .output()
            .unwrap();
        Command::new("git")
            .arg("-C")
            .arg(&path)
            .args(["config", "user.name", "Test"])
            .output()
            .unwrap();
        std::fs::write(path.join("a.txt"), "a").unwrap();
        Command::new("git")
            .arg("-C")
            .arg(&path)
            .args(["add", "."])
            .output()
            .unwrap();
        Command::new("git")
            .arg("-C")
            .arg(&path)
            .args(["commit", "-q", "-m", "init"])
            .output()
            .unwrap();
        // Leak the tempdir for the test process; this is a test-only repo.
        std::mem::forget(dir);
        GitRepo { root: path }
    }

    #[test]
    fn detects_changes_and_staging() {
        let repo = init_repo();
        std::fs::write(repo.root.join("a.txt"), "changed").unwrap();
        std::fs::write(repo.root.join("new.txt"), "new").unwrap();
        let changes = repo.changed_files().unwrap();
        assert!(changes.unstaged.contains(&"a.txt".to_string()));
        assert!(changes.untracked.contains(&"new.txt".to_string()));
    }

    #[test]
    fn staged_files_are_reported() {
        let repo = init_repo();
        std::fs::write(repo.root.join("a.txt"), "changed").unwrap();
        Command::new("git")
            .arg("-C")
            .arg(&repo.root)
            .args(["add", "a.txt"])
            .output()
            .unwrap();
        assert_eq!(repo.staged_files().unwrap(), vec!["a.txt"]);
    }
}
