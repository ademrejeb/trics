//! TRICS shared domain: models, configuration, paths and persistence contracts.

pub mod config;
pub mod errors;
pub mod models;
pub mod paths;
pub mod project;
pub mod report;
pub mod store;

pub use config::Config;
pub use errors::{TricsError, TricsResult};
pub use models::*;
pub use paths::Paths;
pub use project::{discover_project, ProjectRoot};
pub use report::*;
pub use store::{FindingFilter, Store};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
