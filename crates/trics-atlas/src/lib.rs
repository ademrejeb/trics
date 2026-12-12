//! TRICS Atlas — codebase intelligence.
//!
//! Parsing is real tree-sitter AST extraction. Import and call edges are resolved
//! heuristically with explicit confidence (`resolved`, `probable`, `unresolved`);
//! the engine never pretends to have semantic resolution it does not have.

pub mod export;
pub mod graph;
pub mod index;
pub mod languages;
pub mod parse;
pub mod queries;

pub use graph::{build_edges, CodeGraph, GraphBuildStats};
pub use index::{index_project, IndexOptions, IndexReport};
pub use queries::{
    architecture_violations, dead_code, detect_cycles, hotspots, impact, load_architecture_rules,
    search, SearchHit,
};
