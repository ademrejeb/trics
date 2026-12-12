//! Git hook installation inside a managed block, with backups and safe chaining.

use std::path::{Path, PathBuf};

use trics_core::errors::{TricsError, TricsResult};

use crate::git::GitRepo;

pub const MARKER_START: &str = "# >>> trics pre-commit >>>";
pub const MARKER_END: &str = "# <<< trics pre-commit <<<";

#[derive(Debug, Clone, serde::Serialize)]
pub struct HookStatus {
    pub path: PathBuf,
    pub installed: bool,
    pub has_existing_content: bool,
    pub skip_mechanism: String,
    pub note: String,
}

pub fn install_hook(repo: &GitRepo, fail_on: &str) -> TricsResult<HookStatus> {
    let path = hook_path(repo)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let existing = std::fs::read(&path).ok();
    if existing.as_ref().is_some_and(|bytes| bytes.contains(&0u8)) {
        return Err(TricsError::Invalid(
            "existing pre-commit hook is binary; refusing to modify it".to_string(),
        ));
    }
    let existing_text = existing
        .as_ref()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default();
    let had_content = !existing_text.trim().is_empty();
    if existing.is_some() {
        let backup = path.with_extension(format!(
            "trics-backup-{}",
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        ));
        std::fs::copy(&path, &backup)?;
    }
    let block = hook_block(fail_on);
    let updated = if existing_text.contains(MARKER_START) && existing_text.contains(MARKER_END) {
        replace_block(&existing_text, &block)
    } else {
        let mut content = existing_text;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        if !content.is_empty() {
            content.push('\n');
        }
        content.push_str(&block);
        content
    };
    write_atomic(&path, &updated)?;
    set_executable(&path)?;
    Ok(HookStatus {
        path,
        installed: true,
        has_existing_content: had_content,
        skip_mechanism: "set TRICS_SKIP=1 to bypass once (the hook prints a reminder)".to_string(),
        note: "Existing hook content is preserved; only the marked block is managed.".to_string(),
    })
}

pub fn uninstall_hook(repo: &GitRepo) -> TricsResult<HookStatus> {
    let path = hook_path(repo)?;
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    if !existing.contains(MARKER_START) {
        return Ok(HookStatus {
            path,
            installed: false,
            has_existing_content: !existing.trim().is_empty(),
            skip_mechanism: String::new(),
            note: "No TRICS block found.".to_string(),
        });
    }
    let backup = path.with_extension(format!(
        "trics-backup-{}",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    ));
    std::fs::copy(&path, &backup)?;
    let mut updated = String::new();
    let mut inside = false;
    for line in existing.lines() {
        if line.trim() == MARKER_START {
            inside = true;
            continue;
        }
        if inside && line.trim() == MARKER_END {
            inside = false;
            continue;
        }
        if !inside {
            updated.push_str(line);
            updated.push('\n');
        }
    }
    let updated = updated.trim_end();
    if updated.is_empty() {
        let _ = std::fs::remove_file(&path);
    } else {
        write_atomic(&path, &format!("{updated}\n"))?;
    }
    Ok(HookStatus {
        path,
        installed: false,
        has_existing_content: !updated.is_empty(),
        skip_mechanism: String::new(),
        note: "TRICS block removed; other hook content preserved.".to_string(),
    })
}

pub fn hook_status(repo: &GitRepo) -> TricsResult<HookStatus> {
    let path = hook_path(repo)?;
    let content = std::fs::read_to_string(&path).unwrap_or_default();
    Ok(HookStatus {
        path,
        installed: content.contains(MARKER_START),
        has_existing_content: !content.trim().is_empty(),
        skip_mechanism: "TRICS_SKIP=1".to_string(),
        note: if content.trim().is_empty() {
            "No pre-commit hook present.".to_string()
        } else {
            "Existing hook content is preserved.".to_string()
        },
    })
}

fn hook_path(repo: &GitRepo) -> TricsResult<PathBuf> {
    // `git rev-parse --git-path hooks` respects worktrees and custom hooksPath.
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(&repo.root)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .map_err(|error| TricsError::Git(error.to_string()))?;
    if !output.status.success() {
        return Err(TricsError::Git(
            "cannot resolve git hooks directory".to_string(),
        ));
    }
    let hooks = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let hooks = if Path::new(&hooks).is_absolute() {
        PathBuf::from(hooks)
    } else {
        repo.root.join(hooks)
    };
    Ok(hooks.join("pre-commit"))
}

fn hook_block(fail_on: &str) -> String {
    let fail_on = fail_on
        .chars()
        .filter(|ch| ch.is_ascii_alphabetic())
        .collect::<String>();
    format!(
        "{MARKER_START}\n\
         # Managed by `trics guard hook`. Existing hook logic above is preserved.\n\
         if [ -n \"${{TRICS_SKIP:-}}\" ]; then\n\
         \x20 echo \"trics: pre-commit security scan skipped because TRICS_SKIP is set\" >&2\n\
         elif command -v trics >/dev/null 2>&1; then\n\
         \x20 trics guard scan --staged --quiet --fail-on {fail_on} || exit $?\n\
         fi\n\
         {MARKER_END}\n"
    )
}

fn replace_block(existing: &str, block: &str) -> String {
    let Some(start) = existing.find(MARKER_START) else {
        return existing.to_string();
    };
    let Some(end) = existing.find(MARKER_END) else {
        return existing.to_string();
    };
    let end = end + MARKER_END.len();
    let trailing = existing[end..].trim_start_matches('\n');
    format!("{}{}{}", &existing[..start], block, trailing)
}

fn write_atomic(path: &Path, content: &str) -> TricsResult<()> {
    let temporary = path.with_extension("trics-tmp");
    std::fs::write(&temporary, content)?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> TricsResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> TricsResult<()> {
    Ok(())
}
