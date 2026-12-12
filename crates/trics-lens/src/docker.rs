//! Docker Engine client and snapshot collection.

use std::collections::HashMap;
use std::time::Duration;

use bollard::models::{ContainerInspectResponse, ContainerSummary, ImageSummary};
use bollard::query_parameters::{
    InspectContainerOptions, ListContainersOptionsBuilder, ListImagesOptionsBuilder,
    LogsOptionsBuilder, RestartContainerOptions, StatsOptionsBuilder, StopContainerOptions,
};
use bollard::Docker;
use futures_util::StreamExt;
use trics_core::errors::{TricsError, TricsResult};
use trics_core::models::{now, ComposeService, ContainerSnapshot, ImageLayer, ImageRecord};

use crate::compose;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DockerProbe {
    pub available: bool,
    pub endpoint: String,
    pub server_version: Option<String>,
    pub api_version: Option<String>,
    pub operating_system: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct LensSnapshot {
    pub probe: DockerProbe,
    pub containers: Vec<ContainerSnapshot>,
    pub images: Vec<ImageRecord>,
    pub services: Vec<ComposeService>,
    pub compose_files: Vec<String>,
    pub warnings: Vec<String>,
    pub collected_at: Option<chrono::DateTime<chrono::Utc>>,
}

pub struct LensClient {
    docker: Docker,
    endpoint: String,
}

impl LensClient {
    pub async fn connect(context: Option<&str>) -> TricsResult<Self> {
        if let Some(context) = context {
            if std::env::var_os("DOCKER_HOST").is_none() {
                // Context resolution is delegated to the Docker CLI, which is the
                // authoritative source for context endpoints. If the CLI is not
                // installed we fall back to local defaults and say so via probe.
                let output = std::process::Command::new("docker")
                    .args([
                        "context",
                        "inspect",
                        context,
                        "--format",
                        "{{.Endpoints.docker.Host}}",
                    ])
                    .output();
                if let Ok(output) = output {
                    if output.status.success() {
                        let host = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        if !host.is_empty() {
                            return Self::connect_host(&host);
                        }
                    }
                }
            }
        }
        let docker = Docker::connect_with_local_defaults()
            .map_err(|error| TricsError::Docker(error.to_string()))?;
        let endpoint =
            std::env::var("DOCKER_HOST").unwrap_or_else(|_| "local defaults".to_string());
        Ok(Self { docker, endpoint })
    }

    fn connect_host(host: &str) -> TricsResult<Self> {
        let docker = if host.starts_with("unix://") || host.starts_with("npipe://") {
            Docker::connect_with_socket(host, 10, bollard::API_DEFAULT_VERSION)
        } else if host.starts_with("tcp://")
            || host.starts_with("http://")
            || host.starts_with("https://")
        {
            let normalized = host.replace("tcp://", "http://");
            Docker::connect_with_http(&normalized, 10, bollard::API_DEFAULT_VERSION)
        } else {
            Docker::connect_with_local_defaults()
        }
        .map_err(|error| TricsError::Docker(error.to_string()))?;
        Ok(Self {
            docker,
            endpoint: host.to_string(),
        })
    }

    pub async fn probe(&self) -> DockerProbe {
        match self.docker.version().await {
            Ok(version) => DockerProbe {
                available: true,
                endpoint: self.endpoint.clone(),
                server_version: version.version.clone(),
                api_version: version.api_version.clone(),
                operating_system: version.os.clone(),
                message: "Docker daemon reachable".to_string(),
            },
            Err(error) => DockerProbe {
                available: false,
                endpoint: self.endpoint.clone(),
                server_version: None,
                api_version: None,
                operating_system: None,
                message: format!(
                    "Docker daemon unavailable: {error}. Start Docker Desktop/Engine or set DOCKER_HOST, then re-run. Lens-only analysis degrades without affecting Atlas or Guard."
                ),
            },
        }
    }

    pub async fn containers(&self, include_stopped: bool) -> TricsResult<Vec<ContainerSnapshot>> {
        let options = ListContainersOptionsBuilder::default()
            .all(include_stopped)
            .build();
        let summaries = self
            .docker
            .list_containers(Some(options))
            .await
            .map_err(|error| TricsError::Docker(error.to_string()))?;
        let mut containers = Vec::new();
        for summary in summaries {
            match self.container_from_summary(&summary).await {
                Ok(container) => containers.push(container),
                Err(error) => tracing::warn!(%error, "container inspect failed"),
            }
        }
        Ok(containers)
    }

    async fn container_from_summary(
        &self,
        summary: &ContainerSummary,
    ) -> TricsResult<ContainerSnapshot> {
        let id = summary.id.clone().unwrap_or_default();
        let name = summary
            .names
            .as_ref()
            .and_then(|names| names.first())
            .map(|name| name.trim_start_matches('/').to_string())
            .unwrap_or_else(|| id.chars().take(12).collect());
        let labels = summary.labels.clone().unwrap_or_default();
        let compose_project = labels.get("com.docker.compose.project").cloned();
        let compose_service = labels.get("com.docker.compose.service").cloned();
        let ports: Vec<String> = summary
            .ports
            .as_ref()
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(|port| {
                        let public = port.public_port?;
                        let ip = port.ip.as_deref().unwrap_or("0.0.0.0");
                        Some(format!(
                            "{ip}:{public}->{}/{}",
                            port.private_port,
                            port.typ
                                .map(|kind| format!("{kind:?}").to_lowercase())
                                .unwrap_or_else(|| "tcp".to_string())
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let inspect = self
            .docker
            .inspect_container(&id, None::<InspectContainerOptions>)
            .await
            .ok();
        let (
            privileged,
            host_network,
            socket,
            mounts,
            user,
            cap_add,
            exit_code,
            health,
            restarts,
            memory_limit,
            uptime,
        ) = inspect_fields(inspect.as_ref());

        Ok(ContainerSnapshot {
            id,
            name,
            image: summary.image.clone().unwrap_or_default(),
            state: summary
                .state
                .map(|state| format!("{state:?}").to_lowercase())
                .unwrap_or_default(),
            status: summary.status.clone().unwrap_or_default(),
            ports,
            compose_project,
            compose_service,
            cpu_percent: 0.0,
            memory_used: 0,
            memory_limit,
            memory_percent: 0.0,
            network_rx: 0,
            network_tx: 0,
            block_read: 0,
            block_write: 0,
            pids: 0,
            restarts,
            uptime_seconds: uptime,
            privileged,
            host_network,
            docker_socket_mount: socket,
            mounts,
            user,
            cap_add,
            exit_code,
            health,
            sampled_at: Some(now()),
        })
    }

    pub async fn stats(&self, container: &str) -> TricsResult<crate::metrics::StatsSnapshot> {
        let options = StatsOptionsBuilder::default()
            .stream(false)
            .one_shot(true)
            .build();
        let mut stream = self.docker.stats(container, Some(options));
        let Some(stats) = stream.next().await else {
            return Err(TricsError::Docker(format!(
                "no statistics returned for {container}"
            )));
        };
        let stats = stats.map_err(|error| TricsError::Docker(error.to_string()))?;
        Ok(crate::metrics::from_docker_stats(&stats))
    }

    pub async fn fill_metrics(&self, containers: &mut [ContainerSnapshot], interval: Duration) {
        for container in containers.iter_mut() {
            if container.state != "running" {
                continue;
            }
            if let Ok(stats) = self.stats(&container.id).await {
                container.cpu_percent = stats.cpu_percent;
                container.memory_used = stats.memory_used;
                container.memory_limit = stats.memory_limit;
                container.memory_percent = stats.memory_percent;
                container.network_rx = stats.network_rx;
                container.network_tx = stats.network_tx;
                container.block_read = stats.block_read;
                container.block_write = stats.block_write;
                container.pids = stats.pids;
                container.sampled_at = Some(now());
            }
            tokio::time::sleep(interval.min(Duration::from_millis(50))).await;
        }
    }

    pub async fn images(&self, include_layers: bool) -> TricsResult<Vec<ImageRecord>> {
        let images = self
            .docker
            .list_images(Some(ListImagesOptionsBuilder::default().all(true).build()))
            .await
            .map_err(|error| TricsError::Docker(error.to_string()))?;
        let mut result = Vec::new();
        for image in images {
            result.push(self.image_record(&image, include_layers).await);
        }
        Ok(result)
    }

    async fn image_record(&self, summary: &ImageSummary, include_layers: bool) -> ImageRecord {
        let inspect = self.docker.inspect_image(&summary.id).await.ok();
        let config = inspect.as_ref().and_then(|inspect| inspect.config.clone());
        let labels = config
            .as_ref()
            .and_then(|config| config.labels.clone())
            .unwrap_or_default();
        let base_image = labels
            .get("org.opencontainers.image.base.name")
            .cloned()
            .or_else(|| labels.get("org.opencontainers.image.base.digest").cloned());
        let user = config.as_ref().and_then(|config| config.user.clone());
        let command = inspect
            .as_ref()
            .and_then(|inspect| inspect.config.as_ref())
            .and_then(|config| config.cmd.clone())
            .map(|items| items.join(" "));
        let entrypoint = inspect
            .as_ref()
            .and_then(|inspect| inspect.config.as_ref())
            .and_then(|config| config.entrypoint.clone())
            .map(|items| items.join(" "));
        let mut layers = Vec::new();
        if include_layers {
            if let Ok(history) = self.docker.image_history(&summary.id).await {
                for (index, layer) in history.into_iter().enumerate() {
                    layers.push(ImageLayer {
                        index: index as u32 + 1,
                        id: layer.id.chars().take(12).collect(),
                        size: layer.size.max(0) as u64,
                        created_by: Some(layer.created_by),
                    });
                }
            }
        }
        ImageRecord {
            id: summary.id.chars().take(12).collect::<String>(),
            tags: summary.repo_tags.clone(),
            size: summary.size.max(0) as u64,
            created: chrono::DateTime::from_timestamp(summary.created, 0),
            layers,
            base_image,
            command,
            entrypoint,
            user,
        }
    }

    pub async fn image_by_reference(&self, reference: &str) -> TricsResult<ImageRecord> {
        let inspect = self
            .docker
            .inspect_image(reference)
            .await
            .map_err(|error| TricsError::Docker(error.to_string()))?;
        let mut record = ImageRecord {
            id: inspect
                .id
                .clone()
                .unwrap_or_else(|| reference.to_string())
                .chars()
                .take(12)
                .collect(),
            tags: inspect.repo_tags.clone().unwrap_or_default(),
            size: inspect.size.unwrap_or(0).max(0) as u64,
            created: None,
            layers: Vec::new(),
            base_image: None,
            command: inspect
                .config
                .as_ref()
                .and_then(|config| config.cmd.clone())
                .map(|items| items.join(" ")),
            entrypoint: inspect
                .config
                .as_ref()
                .and_then(|config| config.entrypoint.clone())
                .map(|items| items.join(" ")),
            user: inspect
                .config
                .as_ref()
                .and_then(|config| config.user.clone()),
        };
        if let Ok(history) = self.docker.image_history(reference).await {
            for (index, layer) in history.into_iter().enumerate() {
                record.layers.push(ImageLayer {
                    index: index as u32 + 1,
                    id: layer.id.chars().take(12).collect(),
                    size: layer.size.max(0) as u64,
                    created_by: Some(layer.created_by),
                });
            }
        }
        Ok(record)
    }

    pub async fn logs(
        &self,
        container: &str,
        tail: usize,
    ) -> TricsResult<Vec<crate::logs::LogLine>> {
        let tail = tail.to_string();
        let options = LogsOptionsBuilder::default()
            .stdout(true)
            .stderr(true)
            .timestamps(true)
            .follow(false)
            .tail(&tail)
            .build();
        let mut stream = self.docker.logs(container, Some(options));
        let mut lines = Vec::new();
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(output) => {
                    let text = String::from_utf8_lossy(output.as_ref()).into_owned();
                    lines.extend(crate::logs::parse_log_text(&text, Some(container)));
                }
                Err(error) => return Err(TricsError::Docker(error.to_string())),
            }
        }
        Ok(lines)
    }

    /// Stream logs until the container stream closes or the caller drops the
    /// receiver. A drop of the receiver stops the stream.
    pub async fn follow_logs(
        &self,
        container: &str,
        tail: usize,
        sender: tokio::sync::mpsc::UnboundedSender<crate::logs::LogLine>,
    ) -> TricsResult<()> {
        let tail = tail.to_string();
        let options = LogsOptionsBuilder::default()
            .stdout(true)
            .stderr(true)
            .timestamps(true)
            .follow(true)
            .tail(&tail)
            .build();
        let mut stream = self.docker.logs(container, Some(options));
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(output) => {
                    let text = String::from_utf8_lossy(output.as_ref()).into_owned();
                    for line in crate::logs::parse_log_text(&text, Some(container)) {
                        if sender.send(line).is_err() {
                            return Ok(());
                        }
                    }
                }
                Err(error) => return Err(TricsError::Docker(error.to_string())),
            }
        }
        Ok(())
    }

    /// Fetch a snapshot, optionally analysing Compose files even when Docker is
    /// unavailable (configuration analysis never requires a daemon).
    pub async fn snapshot(
        &self,
        root: &std::path::Path,
        include_stopped: bool,
        include_images: bool,
        include_layers: bool,
        interval: Duration,
    ) -> LensSnapshot {
        let probe = self.probe().await;
        let mut warnings = Vec::new();
        let (compose_files, services) = compose::discover(root);
        let mut containers = Vec::new();
        let mut images = Vec::new();
        if probe.available {
            match self.containers(include_stopped).await {
                Ok(mut found) => {
                    self.fill_metrics(&mut found, interval).await;
                    containers = found;
                }
                Err(error) => warnings.push(format!("container listing failed: {error}")),
            }
            if include_images {
                match self.images(include_layers).await {
                    Ok(found) => images = found,
                    Err(error) => warnings.push(format!("image listing failed: {error}")),
                }
            }
        }
        LensSnapshot {
            probe,
            containers,
            images,
            services,
            compose_files,
            warnings,
            collected_at: Some(now()),
        }
    }

    /// Explicit, user-initiated container control. Never called implicitly.
    pub async fn restart(&self, container: &str) -> TricsResult<()> {
        self.docker
            .restart_container(container, None::<RestartContainerOptions>)
            .await
            .map_err(|error| TricsError::Docker(error.to_string()))
    }

    pub async fn stop(&self, container: &str) -> TricsResult<()> {
        self.docker
            .stop_container(container, None::<StopContainerOptions>)
            .await
            .map_err(|error| TricsError::Docker(error.to_string()))
    }
}

type InspectFields = (
    bool,
    bool,
    bool,
    Vec<String>,
    Option<String>,
    Vec<String>,
    Option<i64>,
    Option<String>,
    u64,
    u64,
    u64,
);

fn inspect_fields(inspect: Option<&ContainerInspectResponse>) -> InspectFields {
    let Some(inspect) = inspect else {
        return (
            false,
            false,
            false,
            Vec::new(),
            None,
            Vec::new(),
            None,
            None,
            0,
            0,
            0,
        );
    };
    let host = inspect.host_config.as_ref();
    let privileged = host.and_then(|host| host.privileged).unwrap_or(false);
    let host_network = host
        .and_then(|host| host.network_mode.as_deref())
        .is_some_and(|mode| mode == "host");
    let mounts = inspect
        .mounts
        .as_ref()
        .map(|mounts| {
            mounts
                .iter()
                .map(|mount| {
                    format!(
                        "{}:{}",
                        mount.source.as_deref().unwrap_or(""),
                        mount.destination.as_deref().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let socket = mounts
        .iter()
        .any(|mount| mount.contains("/var/run/docker.sock"));
    let user = inspect
        .config
        .as_ref()
        .and_then(|config| config.user.clone());
    let cap_add = host
        .and_then(|host| host.cap_add.clone())
        .unwrap_or_default();
    let exit_code = inspect.state.as_ref().and_then(|state| state.exit_code);
    let health = inspect
        .state
        .as_ref()
        .and_then(|state| state.health.as_ref())
        .and_then(|health| health.status.as_ref())
        .map(|status| format!("{status:?}").to_lowercase());
    let restarts = inspect.restart_count.unwrap_or(0).max(0) as u64;
    let memory_limit = host.and_then(|host| host.memory).unwrap_or(0).max(0) as u64;
    let uptime = inspect
        .state
        .as_ref()
        .and_then(|state| state.started_at.as_deref())
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        .map(|started| {
            (chrono::Utc::now() - started.with_timezone(&chrono::Utc))
                .num_seconds()
                .max(0) as u64
        })
        .unwrap_or(0);
    (
        privileged,
        host_network,
        socket,
        mounts,
        user,
        cap_add,
        exit_code,
        health,
        restarts,
        memory_limit,
        uptime,
    )
}

#[allow(dead_code)]
fn _summary_probe(_: &HashMap<String, String>) {}
