//! Docker statistics calculations and baseline anomaly detection.

use std::collections::HashMap;

use bollard::models::ContainerStatsResponse;
use trics_core::config::LensConfig;
use trics_core::models::{ContainerSnapshot, DockerAnomaly, MetricSample, Severity};

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct StatsSnapshot {
    pub cpu_percent: f64,
    pub memory_used: u64,
    pub memory_limit: u64,
    pub memory_percent: f64,
    pub network_rx: u64,
    pub network_tx: u64,
    pub block_read: u64,
    pub block_write: u64,
    pub pids: u64,
}

pub fn from_docker_stats(stats: &ContainerStatsResponse) -> StatsSnapshot {
    let cpu = stats.cpu_stats.as_ref();
    let pre = stats.precpu_stats.as_ref();
    let cpu_total = cpu
        .and_then(|stats| stats.cpu_usage.as_ref())
        .and_then(|usage| usage.total_usage)
        .unwrap_or(0);
    let pre_total = pre
        .and_then(|stats| stats.cpu_usage.as_ref())
        .and_then(|usage| usage.total_usage)
        .unwrap_or(0);
    let system = cpu.and_then(|stats| stats.system_cpu_usage).unwrap_or(0);
    let pre_system = pre.and_then(|stats| stats.system_cpu_usage).unwrap_or(0);
    let online = cpu
        .and_then(|stats| stats.online_cpus)
        .or_else(|| {
            cpu.and_then(|stats| stats.cpu_usage.as_ref())
                .and_then(|usage| usage.percpu_usage.as_ref())
                .map(|cores| cores.len() as u32)
        })
        .unwrap_or(1)
        .max(1);
    let cpu_delta = cpu_total.saturating_sub(pre_total);
    let system_delta = system.saturating_sub(pre_system);
    let cpu_percent = if system_delta > 0 {
        cpu_delta as f64 / system_delta as f64 * online as f64 * 100.0
    } else {
        0.0
    };

    let memory = stats.memory_stats.as_ref();
    let cache = memory
        .and_then(|memory| memory.stats.as_ref())
        .map(|stats| {
            stats
                .get("cache")
                .or_else(|| stats.get("inactive_file"))
                .copied()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let memory_used = memory
        .and_then(|memory| memory.usage)
        .unwrap_or(0)
        .saturating_sub(cache);
    let memory_limit = memory.and_then(|memory| memory.limit).unwrap_or(0);
    let memory_percent = if memory_limit > 0 {
        memory_used as f64 / memory_limit as f64 * 100.0
    } else {
        0.0
    };

    let (network_rx, network_tx) = stats
        .networks
        .as_ref()
        .map(|networks| {
            networks.values().fold((0u64, 0u64), |acc, network| {
                (
                    acc.0 + network.rx_bytes.unwrap_or(0),
                    acc.1 + network.tx_bytes.unwrap_or(0),
                )
            })
        })
        .unwrap_or((0, 0));

    let (block_read, block_write) = stats
        .blkio_stats
        .as_ref()
        .and_then(|blkio| blkio.io_service_bytes_recursive.as_ref())
        .map(|entries| {
            entries.iter().fold((0u64, 0u64), |acc, entry| {
                match entry.op.as_deref().unwrap_or("") {
                    "read" | "Read" => (acc.0 + entry.value.unwrap_or(0), acc.1),
                    "write" | "Write" => (acc.0, acc.1 + entry.value.unwrap_or(0)),
                    _ => acc,
                }
            })
        })
        .unwrap_or((0, 0));

    let pids = stats
        .pids_stats
        .as_ref()
        .and_then(|stats| stats.current)
        .unwrap_or(0);

    StatsSnapshot {
        cpu_percent: round(cpu_percent),
        memory_used,
        memory_limit,
        memory_percent: round(memory_percent),
        network_rx,
        network_tx,
        block_read,
        block_write,
        pids,
    }
}

fn round(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

pub fn detect_anomalies(
    containers: &[ContainerSnapshot],
    samples: &[MetricSample],
    config: &LensConfig,
) -> Vec<DockerAnomaly> {
    let mut grouped: HashMap<&str, Vec<&MetricSample>> = HashMap::new();
    for sample in samples {
        grouped
            .entry(sample.container_id.as_str())
            .or_default()
            .push(sample);
    }
    for values in grouped.values_mut() {
        values.sort_by_key(|sample| sample.sampled_at);
    }
    let mut anomalies = Vec::new();
    for container in containers {
        if container.restarts >= config.restart_threshold as u64 && container.restarts > 0 {
            anomalies.push(DockerAnomaly {
                container: container.name.clone(),
                kind: "restarts".into(),
                detail: format!(
                    "Container restarted {} times (threshold {}).",
                    container.restarts, config.restart_threshold
                ),
                severity: Severity::High,
            });
        }
        if container.cpu_percent >= config.cpu_high_percent {
            anomalies.push(DockerAnomaly {
                container: container.name.clone(),
                kind: "cpu".into(),
                detail: format!("Current CPU is {:.1}%.", container.cpu_percent),
                severity: Severity::Medium,
            });
        }
        if container.memory_percent >= config.memory_high_percent {
            anomalies.push(DockerAnomaly {
                container: container.name.clone(),
                kind: "memory".into(),
                detail: format!(
                    "Current memory is {:.1}% of the limit.",
                    container.memory_percent
                ),
                severity: Severity::Medium,
            });
        }
        if let Some(values) = grouped.get(container.id.as_str()) {
            let recent: Vec<&&MetricSample> = values.iter().rev().take(3).collect();
            if recent.len() == 3
                && recent
                    .iter()
                    .all(|sample| sample.cpu_percent >= config.cpu_high_percent)
            {
                anomalies.push(DockerAnomaly {
                    container: container.name.clone(),
                    kind: "sustained-cpu".into(),
                    detail: format!(
                        "CPU stayed above {:.0}% for three consecutive samples.",
                        config.cpu_high_percent
                    ),
                    severity: Severity::High,
                });
            }
            if recent.len() == 3
                && recent.iter().all(|sample| {
                    sample.memory_limit > 0
                        && sample.memory_used as f64 / sample.memory_limit as f64 * 100.0
                            >= config.memory_high_percent
                })
            {
                anomalies.push(DockerAnomaly {
                    container: container.name.clone(),
                    kind: "sustained-memory".into(),
                    detail: "Memory stayed above the threshold for three samples.".into(),
                    severity: Severity::High,
                });
            }
            if let (Some(first), Some(last)) = (values.first(), values.last()) {
                let growth = last.memory_used.saturating_sub(first.memory_used);
                if growth > 100 * 1024 * 1024
                    && first.memory_used > 0
                    && growth as f64 / first.memory_used as f64 > 0.5
                {
                    anomalies.push(DockerAnomaly {
                        container: container.name.clone(),
                        kind: "memory-growth".into(),
                        detail: format!(
                            "Memory grew by {} across the sampled window.",
                            human_bytes(growth)
                        ),
                        severity: Severity::Medium,
                    });
                }
            }
        }
        if container.state == "exited" && container.exit_code.unwrap_or(0) != 0 {
            anomalies.push(DockerAnomaly {
                container: container.name.clone(),
                kind: "unexpected-exit".into(),
                detail: format!(
                    "Container exited with code {}.",
                    container.exit_code.unwrap_or(-1)
                ),
                severity: Severity::Medium,
            });
        }
    }
    anomalies
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::now;

    fn sample(cpu: f64, mem: u64, ts: i64) -> MetricSample {
        MetricSample {
            project_id: "p".into(),
            container_id: "c1".into(),
            sampled_at: chrono::DateTime::from_timestamp(ts, 0).unwrap(),
            cpu_percent: cpu,
            memory_used: mem,
            memory_limit: 1_000_000_000,
            network_rx: 0,
            network_tx: 0,
        }
    }

    fn container() -> ContainerSnapshot {
        ContainerSnapshot {
            id: "c1".into(),
            name: "api".into(),
            image: "api:1".into(),
            state: "running".into(),
            status: "Up".into(),
            ports: vec![],
            compose_project: None,
            compose_service: None,
            cpu_percent: 95.0,
            memory_used: 900_000_000,
            memory_limit: 1_000_000_000,
            memory_percent: 90.0,
            network_rx: 0,
            network_tx: 0,
            block_read: 0,
            block_write: 0,
            pids: 1,
            restarts: 4,
            uptime_seconds: 10,
            privileged: false,
            host_network: false,
            docker_socket_mount: false,
            mounts: vec![],
            user: None,
            cap_add: vec![],
            exit_code: None,
            health: None,
            sampled_at: Some(now()),
        }
    }

    #[test]
    fn sustained_high_cpu_is_not_a_single_spike() {
        let config = LensConfig::default();
        let samples = vec![
            sample(95.0, 100, 1),
            sample(96.0, 100, 2),
            sample(97.0, 100, 3),
        ];
        let anomalies = detect_anomalies(&[container()], &samples, &config);
        assert!(anomalies.iter().any(|a| a.kind == "sustained-cpu"));
    }

    #[test]
    fn one_spike_does_not_trigger_sustained() {
        let config = LensConfig::default();
        let samples = vec![
            sample(10.0, 100, 1),
            sample(10.0, 100, 2),
            sample(99.0, 100, 3),
        ];
        let anomalies = detect_anomalies(&[container()], &samples, &config);
        assert!(!anomalies.iter().any(|a| a.kind == "sustained-cpu"));
    }

    #[test]
    fn human_bytes_formats() {
        assert_eq!(human_bytes(1536), "1.5 KiB");
    }
}
