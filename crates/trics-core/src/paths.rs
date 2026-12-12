//! Platform-correct TRICS paths.
//!
//! `TRICS_HOME` overrides every location (tests and portable installs rely on it).

use std::path::{Path, PathBuf};

use crate::errors::{TricsError, TricsResult};

#[derive(Debug, Clone)]
pub struct Paths {
    pub base: PathBuf,
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub db_path: PathBuf,
    pub config_path: PathBuf,
    pub backup_dir: PathBuf,
    pub report_dir: PathBuf,
}

impl Paths {
    pub fn resolve() -> TricsResult<Self> {
        if let Ok(home) = std::env::var("TRICS_HOME") {
            return Ok(Self::for_base(PathBuf::from(home)));
        }
        let project = directories::ProjectDirs::from("dev", "trics", "trics").ok_or_else(|| {
            TricsError::Config("cannot determine a home directory; set TRICS_HOME".to_string())
        })?;
        Ok(Self::for_dirs(
            project.data_dir(),
            project.config_dir(),
            project.cache_dir(),
        ))
    }

    /// Everything under one directory. Used by `TRICS_HOME` and tests.
    pub fn for_base(base: impl Into<PathBuf>) -> Self {
        let base = base.into();
        Self::for_dirs(&base, &base, &base)
    }

    fn for_dirs(data: &Path, config: &Path, cache: &Path) -> Self {
        let db_path = std::env::var_os("TRICS_DB")
            .map(PathBuf::from)
            .unwrap_or_else(|| data.join("trics.db"));
        let config_path = std::env::var_os("TRICS_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| config.join("config.toml"));
        Self {
            base: data.to_path_buf(),
            data_dir: data.to_path_buf(),
            config_dir: config.to_path_buf(),
            cache_dir: cache.to_path_buf(),
            db_path,
            config_path,
            backup_dir: data.join("backups"),
            report_dir: data.join("reports"),
        }
    }

    pub fn ensure(&self) -> TricsResult<()> {
        for directory in [
            &self.data_dir,
            &self.config_dir,
            &self.cache_dir,
            &self.backup_dir,
            &self.report_dir,
        ] {
            std::fs::create_dir_all(directory)?;
        }
        Ok(())
    }

    pub fn backup_path(&self, label: &str) -> PathBuf {
        let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        self.backup_dir.join(format!("trics-{stamp}-{label}.db"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_override_keeps_everything_together() {
        let temp = tempfile::tempdir().unwrap();
        std::env::set_var("TRICS_HOME", temp.path());
        std::env::remove_var("TRICS_DB");
        std::env::remove_var("TRICS_CONFIG");
        let paths = Paths::resolve().unwrap();
        assert_eq!(paths.db_path, temp.path().join("trics.db"));
        assert_eq!(paths.config_path, temp.path().join("config.toml"));
        std::env::remove_var("TRICS_HOME");
    }

    #[test]
    fn ensure_creates_directories() {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths::for_base(temp.path().join("nested"));
        paths.ensure().unwrap();
        assert!(paths.backup_dir.is_dir());
        assert!(paths.report_dir.is_dir());
    }
}
