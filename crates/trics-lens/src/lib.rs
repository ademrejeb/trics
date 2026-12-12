//! TRICS Lens — Docker observability.
//!
//! Real Docker Engine API integration through Bollard. When no daemon is
//! reachable, the engine returns an explicit availability error and callers
//! degrade gracefully. Docker is never modified implicitly.

pub mod compose;
pub mod docker;
pub mod logs;
pub mod metrics;
pub mod relationships;
pub mod security;

use trics_core::models::{ContainerSnapshot, DockerAnomaly, Finding, MetricSample};

pub use compose::{parse_compose_file, ComposeFile};
pub use docker::{DockerProbe, LensClient, LensSnapshot};
pub use logs::{LogLine, SeverityHint};
pub use metrics::StatsSnapshot;
pub use relationships::Relationship;

#[derive(Debug, Clone, Default)]
pub struct CollectOptions {
    pub include_stopped: bool,
    pub include_images: bool,
    pub include_layers: bool,
    pub with_logs: Option<String>,
    pub log_tail: usize,
}

#[derive(Debug, Clone, Default)]
pub struct LensReport {
    pub snapshot: LensSnapshot,
    pub findings: Vec<Finding>,
    pub anomalies: Vec<DockerAnomaly>,
    pub samples: Vec<MetricSample>,
}

/// Container security findings derived from real inspect data.
pub fn security_findings(project_id: &str, containers: &[ContainerSnapshot]) -> Vec<Finding> {
    security::scan(project_id, containers)
}

/// Anomaly detection over prior samples plus the current snapshot.
pub fn anomalies(
    containers: &[ContainerSnapshot],
    samples: &[MetricSample],
    config: &trics_core::config::LensConfig,
) -> Vec<DockerAnomaly> {
    metrics::detect_anomalies(containers, samples, config)
}
