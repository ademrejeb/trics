//! TRICS SQLite persistence. One database holds every project; all rows are
//! scoped by `project_id` and cascade from the project.

mod repo;

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::Connection;
use trics_core::errors::{TricsError, TricsResult};

pub use repo::StoreError;

pub(crate) type StoreResult<T> = std::result::Result<T, StoreError>;

pub mod migrations {
    pub const MIGRATIONS: &[(i64, &str)] = &[(1, include_str!("migrations/0001_initial.sql"))];

    pub fn latest_version() -> i64 {
        MIGRATIONS.last().map(|(version, _)| *version).unwrap_or(0)
    }
}

pub struct SqliteStore {
    pub(crate) conn: Mutex<Connection>,
    pub(crate) path: PathBuf,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore")
            .field("path", &self.path)
            .finish()
    }
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> TricsResult<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let existed = path.exists();
        let connection =
            Connection::open(&path).map_err(|error| TricsError::Storage(error.to_string()))?;
        Self::prepare(connection, path, existed)
    }

    pub fn open_in_memory() -> TricsResult<Self> {
        let connection =
            Connection::open_in_memory().map_err(|error| TricsError::Storage(error.to_string()))?;
        Self::prepare(connection, PathBuf::from(":memory:"), false)
    }

    fn prepare(mut connection: Connection, path: PathBuf, existed: bool) -> TricsResult<Self> {
        configure(&connection)?;
        migrate(&mut connection, &path, existed)?;
        Ok(Self {
            conn: Mutex::new(connection),
            path,
        })
    }

    pub(crate) fn lock(&self) -> StoreResult<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| {
            TricsError::Storage("database lock poisoned by a previous panic".to_string()).into()
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn configure(connection: &Connection) -> TricsResult<()> {
    connection
        .execute_batch(
            "PRAGMA foreign_keys = ON;\
             PRAGMA busy_timeout = 5000;\
             PRAGMA synchronous = NORMAL;\
             PRAGMA temp_store = MEMORY;\
             PRAGMA trusted_schema = OFF;",
        )
        .map_err(|error| TricsError::Storage(error.to_string()))?;
    let _ = connection.pragma_update(None, "journal_mode", "WAL");
    Ok(())
}

fn migrate(connection: &mut Connection, path: &Path, existed: bool) -> TricsResult<()> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (\
                version INTEGER PRIMARY KEY,\
                applied_at TEXT NOT NULL\
             );",
        )
        .map_err(|error| TricsError::Storage(error.to_string()))?;
    let current: i64 = connection
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(|error| TricsError::Storage(error.to_string()))?;
    let latest = migrations::latest_version();
    if current > latest {
        return Err(TricsError::Storage(format!(
            "database schema v{current} is newer than this build (v{latest})"
        )));
    }
    if current == latest {
        return Ok(());
    }
    if existed && current > 0 {
        let backup = path.with_extension(format!("pre-v{current}.bak"));
        if !backup.exists() {
            if let Err(error) = std::fs::copy(path, &backup) {
                tracing::warn!(path = %backup.display(), %error, "pre-migration backup failed");
            }
        }
    }
    for (version, sql) in migrations::MIGRATIONS
        .iter()
        .filter(|(version, _)| *version > current)
    {
        let transaction = connection
            .transaction()
            .map_err(|error| TricsError::Storage(error.to_string()))?;
        transaction
            .execute_batch(sql)
            .map_err(|error| TricsError::Storage(error.to_string()))?;
        transaction
            .execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                rusqlite::params![version, trics_core::models::now().to_rfc3339()],
            )
            .map_err(|error| TricsError::Storage(error.to_string()))?;
        transaction
            .commit()
            .map_err(|error| TricsError::Storage(error.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_and_reports_integrity() {
        let store = SqliteStore::open_in_memory().unwrap();
        let report = trics_core::Store::integrity_check(&store).unwrap();
        assert!(report.iter().all(|line| line == "ok"), "{report:?}");
    }
}
