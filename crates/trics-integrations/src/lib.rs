//! Git plumbing, hooks and the editor integration protocol.
//!
//! All Git commands use direct argv (no shell). Hooks are managed inside a marked
//! block so pre-existing hooks keep working.

pub mod git;
pub mod hooks;
pub mod protocol;

pub use git::{ChangeMode, ChangedFiles, GitRepo};
pub use hooks::{hook_status, install_hook, uninstall_hook, HookStatus};
pub use protocol::{EditorAnalysis, EditorDiagnostic};
