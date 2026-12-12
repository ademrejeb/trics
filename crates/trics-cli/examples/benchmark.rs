//! Reproducible local benchmark: generate a synthetic project, index it, query
//! it and scan it. Prints JSON so results are not hand-copied.
//!
//! Run: cargo run --release -p trics-cli --example benchmark
//! It writes only inside a temporary directory.

use std::time::Instant;

use trics_core::config::Config;
use trics_core::models::{now, Project};
use trics_core::Store;

fn main() -> anyhow::Result<()> {
    let files_per_language = std::env::var("BENCH_FILES_PER_LANGUAGE")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(300)
        .max(10);
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("synthetic");
    std::fs::create_dir_all(root.join("src/rust"))?;
    std::fs::create_dir_all(root.join("src/ts"))?;
    std::fs::create_dir_all(root.join("src/python"))?;
    std::fs::create_dir_all(root.join("src/go"))?;
    let mut total_files = 0;
    for index in 0..files_per_language {
        let previous = index.saturating_sub(1);
        std::fs::write(
            root.join(format!("src/rust/mod_{index}.rs")),
            format!(
                "pub fn function_{index}(value: i64) -> i64 {{ function_{previous}(value) + {index} }}\npub fn function_{previous}(value: i64) -> i64 {{ value }}\n"
            ),
        )?;
        std::fs::write(
            root.join(format!("src/ts/mod_{index}.ts")),
            format!(
                "import {{ helper_{previous} }} from './mod_{previous}';\nexport function helper_{index}(value: number) {{ return helper_{previous}(value) + {index}; }}\n"
            ),
        )?;
        std::fs::write(
            root.join(format!("src/python/mod_{index}.py")),
            format!(
                "from .mod_{previous} import helper_{previous}\n\ndef helper_{index}(value):\n    return helper_{previous}(value) + {index}\n"
            ),
        )?;
        std::fs::write(
            root.join(format!("src/go/mod_{index}.go")),
            format!(
                "package bench\n\nfunc helper{index}(value int) int {{ return helper{previous}(value) + {index} }}\n"
            ),
        )?;
        total_files += 4;
    }
    std::fs::write(
        root.join("Dockerfile"),
        "FROM rust:1.80 AS build\nWORKDIR /app\nCOPY . .\nRUN cargo build --release\nFROM debian:bookworm-slim\nUSER 1000\nCMD [\"/app/bench\"]\n",
    )?;
    let project = Project {
        id: "bench".into(),
        name: "synthetic-bench".into(),
        root: root.to_string_lossy().replace('\\', "/"),
        description: String::new(),
        created_at: now(),
        updated_at: now(),
        last_indexed_at: None,
        last_analysis_at: None,
    };
    let store = trics_storage::SqliteStore::open_in_memory()?;
    store.insert_project(&project)?;
    let config = Config::default();

    let started = Instant::now();
    let index = trics_atlas::index_project(
        &project,
        &config,
        &store,
        &trics_atlas::IndexOptions {
            full: true,
            ..Default::default()
        },
    )?;
    let index_ms = started.elapsed().as_secs_f64() * 1000.0;

    let started = Instant::now();
    let incremental = trics_atlas::index_project(
        &project,
        &config,
        &store,
        &trics_atlas::IndexOptions::default(),
    )?;
    let incremental_ms = started.elapsed().as_secs_f64() * 1000.0;

    let started = Instant::now();
    let mut hit_count = 0usize;
    for _ in 0..100 {
        hit_count += trics_atlas::search(&store, &project.id, "helper_42")?.len();
    }
    let search_avg_ms = started.elapsed().as_secs_f64() * 1000.0 / 100.0;

    let graph = trics_atlas::CodeGraph::from_store(&store, &project.id)?;
    let started = Instant::now();
    let cycles = trics_atlas::detect_cycles(&graph);
    let hotspots = trics_atlas::hotspots(&graph);
    let graph_ms = started.elapsed().as_secs_f64() * 1000.0;

    let started = Instant::now();
    let guard = trics_guard::scan(
        &project,
        &config,
        &trics_guard::GuardOptions {
            offline: true,
            include_dependencies: false,
            ..Default::default()
        },
        None,
        temp.path(),
    )?;
    let guard_ms = started.elapsed().as_secs_f64() * 1000.0;

    let db_path = temp.path().join("bench.db");
    store.backup_to(&db_path)?;
    let db_bytes = std::fs::metadata(&db_path)?.len();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "files_generated": total_files,
            "files_per_language": files_per_language,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "files_indexed": index.files,
            "symbols": index.symbols,
            "edges": index.edges,
            "index_ms": round(index_ms),
            "search_avg_ms_100_queries": round(search_avg_ms),
            "search_hits_avg": hit_count / 100,
            "incremental_index_ms": round(incremental_ms),
            "incremental_unchanged_files": incremental.unchanged,
            "graph_cycles_hotspots_ms": round(graph_ms),
            "guard_files_scanned": guard.files_scanned,
            "guard_ms": round(guard_ms),
            "guard_findings": guard.findings.len(),
            "cycles": cycles.len(),
            "hotspots": hotspots.len(),
            "database_bytes": db_bytes,
            "notes": "Synthetic files; timings include debug/release profile as invoked and are not universal benchmarks."
        }))?
    );
    Ok(())
}

fn round(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}
