//! Incremental indexing: git-aware discovery, content hashes, AST parsing and
//! graph persistence.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ignore::WalkBuilder;
use sha2::Digest;
use trics_core::config::Config;
use trics_core::errors::{TricsError, TricsResult};
use trics_core::models::{now, FileRecord, Language, Project};
use trics_core::Store;

use crate::graph::build_edges;
use crate::parse::parse_source;

#[derive(Clone, Debug)]
pub struct IndexProgress {
    pub phase: &'static str,
    pub done: usize,
    pub total: usize,
}

pub type ProgressFn = Arc<dyn Fn(IndexProgress) + Send + Sync>;

#[derive(Clone, Default)]
pub struct IndexOptions {
    pub full: bool,
    pub cancel: Option<Arc<AtomicBool>>,
    pub progress: Option<ProgressFn>,
}

#[derive(Debug, Clone, Default)]
pub struct IndexReport {
    pub files: usize,
    pub parsed: usize,
    pub unchanged: usize,
    pub deleted: usize,
    pub errors: usize,
    pub symbols: usize,
    pub edges: usize,
    pub duration_ms: u64,
    pub languages: std::collections::BTreeMap<String, usize>,
}

struct PendingFile {
    relative: String,
    absolute: PathBuf,
    language: Language,
    size: u64,
    modified_at: chrono::DateTime<chrono::Utc>,
}

struct ParsedOutcome {
    record: FileRecord,
    parsed: Option<crate::parse::ParsedFile>,
}

pub fn index_project(
    project: &Project,
    config: &Config,
    store: &dyn Store,
    options: &IndexOptions,
) -> TricsResult<IndexReport> {
    let started = Instant::now();
    let root = PathBuf::from(&project.root);
    if !root.is_dir() {
        return Err(TricsError::invalid(format!(
            "project root {} no longer exists",
            project.root
        )));
    }
    if let Some(progress) = &options.progress {
        progress(IndexProgress {
            phase: "discover",
            done: 0,
            total: 0,
        });
    }
    let discovered = discover_files(&root, config)?;
    let total = discovered.len();
    if cancelled(options) {
        return Err(TricsError::Cancelled);
    }

    let existing = store.list_files(&project.id)?;
    let existing_map: HashMap<&str, &FileRecord> = existing
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let discovered_paths: HashSet<&str> = discovered
        .iter()
        .map(|file| file.relative.as_str())
        .collect();

    let mut deleted = Vec::new();
    for file in &existing {
        if !discovered_paths.contains(file.path.as_str()) {
            deleted.push(file.path.clone());
        }
    }

    let mut languages: std::collections::BTreeMap<String, usize> = Default::default();
    for file in &discovered {
        *languages
            .entry(file.language.as_str().to_string())
            .or_insert(0) += 1;
    }

    // Decide what must be parsed. `--full` reparses everything; default mode
    // hashes files and reuses stored analyses for unchanged files.
    let mut to_parse: Vec<&PendingFile> = Vec::new();
    let mut unchanged = 0usize;
    for file in &discovered {
        if options.full {
            to_parse.push(file);
            continue;
        }
        let known = existing_map.get(file.relative.as_str());
        match known {
            Some(record) => {
                let bytes = std::fs::read(&file.absolute)?;
                let hash = sha256(&bytes);
                if hash == record.hash && record.size == file.size {
                    unchanged += 1;
                } else {
                    to_parse.push(file);
                }
            }
            None => to_parse.push(file),
        }
    }
    if let Some(progress) = &options.progress {
        progress(IndexProgress {
            phase: "parse",
            done: 0,
            total: to_parse.len(),
        });
    }

    let counter = AtomicUsize::new(0);
    let parsed_files: Vec<ParsedOutcome> = if to_parse.len() > 1 {
        use rayon::prelude::*;
        to_parse
            .par_iter()
            .map(|file| {
                let outcome = parse_one(project, file);
                let done = counter.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(progress) = &options.progress {
                    if done % 10 == 0 || done == to_parse.len() {
                        progress(IndexProgress {
                            phase: "parse",
                            done,
                            total: to_parse.len(),
                        });
                    }
                }
                outcome
            })
            .collect::<TricsResult<Vec<_>>>()?
    } else {
        let mut outcomes = Vec::new();
        for (index, file) in to_parse.iter().enumerate() {
            outcomes.push(parse_one(project, file)?);
            if let Some(progress) = &options.progress {
                progress(IndexProgress {
                    phase: "parse",
                    done: index + 1,
                    total: to_parse.len(),
                });
            }
        }
        outcomes
    };
    if cancelled(options) {
        return Err(TricsError::Cancelled);
    }

    let mut errors = 0usize;
    for outcome in &parsed_files {
        if outcome.record.parse_errors.is_some() {
            errors += 1;
        }
        store.upsert_file(&outcome.record)?;
        match &outcome.parsed {
            Some(parsed) => {
                store.replace_file_symbols(&project.id, &outcome.record.path, &parsed.symbols)?;
                store.replace_file_analysis(&parsed.analysis)?;
            }
            None => {
                store.replace_file_symbols(&project.id, &outcome.record.path, &[])?;
            }
        }
    }
    for path in &deleted {
        store.delete_file(&project.id, path)?;
        store.delete_file_analysis(&project.id, path)?;
    }

    if let Some(progress) = &options.progress {
        progress(IndexProgress {
            phase: "graph",
            done: 0,
            total: 0,
        });
    }
    let analyses = store.list_file_analyses(&project.id)?;
    let symbols = store.list_symbols(&project.id)?;
    let (edges, _stats) = build_edges(&project.id, &analyses, &symbols);
    store.replace_edges(&project.id, &edges)?;

    let mut updated = project.clone();
    updated.last_indexed_at = Some(now());
    updated.updated_at = now();
    store.update_project(&updated)?;

    let report = IndexReport {
        files: total,
        parsed: parsed_files.len(),
        unchanged,
        deleted: deleted.len(),
        errors,
        symbols: symbols.len(),
        edges: edges.len(),
        duration_ms: started.elapsed().as_millis() as u64,
        languages,
    };
    if let Some(progress) = &options.progress {
        progress(IndexProgress {
            phase: "done",
            done: total,
            total,
        });
    }
    Ok(report)
}

fn cancelled(options: &IndexOptions) -> bool {
    options
        .cancel
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn parse_one(project: &Project, file: &PendingFile) -> TricsResult<ParsedOutcome> {
    let bytes = std::fs::read(&file.absolute)?;
    let hash = sha256(&bytes);
    let content = String::from_utf8_lossy(&bytes);
    let binary = bytes.iter().take(1024).any(|byte| *byte == 0);
    let (parsed, parse_error) = if binary {
        (None, Some("binary content skipped".to_string()))
    } else {
        let parsed = parse_source(&project.id, &file.relative, file.language, &content);
        let error = if parsed.parse_errors.is_empty() {
            None
        } else {
            Some(parsed.parse_errors.join("; "))
        };
        (Some(parsed), error)
    };
    let lines = parsed
        .as_ref()
        .map(|parsed| parsed.lines)
        .unwrap_or_else(|| content.lines().count().max(1) as u64);
    Ok(ParsedOutcome {
        record: FileRecord {
            project_id: project.id.clone(),
            path: file.relative.clone(),
            language: file.language,
            hash,
            size: file.size,
            lines,
            modified_at: file.modified_at,
            indexed_at: now(),
            parse_errors: parse_error,
        },
        parsed,
    })
}

fn sha256(bytes: &[u8]) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn discover_files(root: &Path, config: &Config) -> TricsResult<Vec<PendingFile>> {
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(config.atlas.follow_symlinks)
        .max_filesize(Some(config.atlas.max_file_size_bytes));
    let configured: Vec<&str> = config
        .atlas
        .exclude
        .iter()
        .map(String::as_str)
        .chain(config.guard.exclude.iter().map(String::as_str))
        .collect();
    let mut files = Vec::new();
    for entry in builder.build().flatten() {
        let path = entry.path();
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let relative = match path.strip_prefix(root) {
            Ok(relative) => relative.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };
        if is_excluded(&relative, &configured) {
            continue;
        }
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        let Some(language) = Language::from_extension(extension) else {
            continue;
        };
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.len() > config.atlas.max_file_size_bytes {
            continue;
        }
        if metadata.file_type().is_symlink() && !config.atlas.follow_symlinks {
            continue;
        }
        let modified_at = metadata
            .modified()
            .ok()
            .map(chrono::DateTime::<chrono::Utc>::from)
            .unwrap_or_else(now);
        files.push(PendingFile {
            relative,
            absolute: path.to_path_buf(),
            language,
            size: metadata.len(),
            modified_at,
        });
    }
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(files)
}

fn is_excluded(relative: &str, configured: &[&str]) -> bool {
    const DEFAULT_DIRS: &[&str] = &[
        ".git",
        "target",
        "node_modules",
        "dist",
        "build",
        "out",
        ".next",
        ".nuxt",
        "vendor",
        "venv",
        ".venv",
        "__pycache__",
        "coverage",
        ".turbo",
        ".idea",
        ".vscode",
        "Pods",
    ];
    for component in relative.split('/') {
        if DEFAULT_DIRS.contains(&component) {
            return true;
        }
    }
    for pattern in configured {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_exclusions_match_directories() {
        assert!(is_excluded("target/debug/app.rs", &[]));
        assert!(is_excluded("node_modules/pkg/index.js", &[]));
        assert!(is_excluded("src/generated/x.rs", &["src/generated"]));
        assert!(!is_excluded("src/main.rs", &[]));
    }

    #[test]
    fn sha256_is_stable() {
        assert_eq!(sha256(b"abc"), sha256(b"abc"));
        assert_ne!(sha256(b"abc"), sha256(b"abd"));
    }
}
