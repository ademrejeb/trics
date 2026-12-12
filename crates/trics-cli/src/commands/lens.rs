//! Lens commands. Docker unavailability is reported, never simulated.

use std::time::Duration;

use anyhow::Context as _;
use trics_core::models::FindingStatus;
use trics_guard::sarif;

use crate::args::{Format, ImageCommand, LensCommand};
use crate::context::Context;
use crate::output::{human_findings, print_json, resolved_format};

pub async fn run(cli: &crate::args::Cli, command: LensCommand) -> anyhow::Result<i32> {
    match command {
        LensCommand::Ps { all, stats } => ps(cli, all, stats).await.map(|_| 0),
        LensCommand::Stats => stats(cli).await.map(|_| 0),
        LensCommand::Watch { interval } => watch(cli, interval).await.map(|_| 0),
        LensCommand::Logs {
            container,
            tail,
            follow,
            output,
        } => logs(cli, &container, tail, follow, output.as_deref())
            .await
            .map(|_| 0),
        LensCommand::Images { layers } => images(cli, layers).await.map(|_| 0),
        LensCommand::Image { command } => image(cli, command).await.map(|_| 0),
        LensCommand::Graph => graph(cli).await.map(|_| 0),
        LensCommand::Security => security(cli).await.map(|_| 0),
    }
}

async fn connect_client(config: &trics_core::Config) -> anyhow::Result<trics_lens::LensClient> {
    let client = trics_lens::LensClient::connect(config.lens.docker_context.as_deref())
        .await
        .context("connect to Docker Engine")?;
    Ok(client)
}

async fn ps(cli: &crate::args::Cli, all: bool, with_stats: bool) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let client = connect_client(&context.config).await?;
    let probe = client.probe().await;
    if !probe.available {
        anyhow::bail!("{}", probe.message);
    }
    let mut containers = client
        .containers(all || context.config.lens.include_stopped)
        .await?;
    if with_stats {
        client
            .fill_metrics(&mut containers, Duration::from_millis(20))
            .await;
    }
    if format == Format::Json {
        print_json(&serde_json::json!({
            "probe": probe,
            "containers": containers,
        }))?;
    } else {
        println!(
            "{:<24} {:<9} {:>7} {:>10} {:>10} {:>8}  PORTS",
            "NAME", "STATE", "CPU%", "MEM", "LIMIT", "RESTARTS"
        );
        for container in &containers {
            println!(
                "{:<24} {:<9} {:>7.2} {:>10} {:>10} {:>8}  {}",
                truncate(&container.name, 24),
                truncate(&container.state, 9),
                container.cpu_percent,
                trics_lens::metrics::human_bytes(container.memory_used),
                trics_lens::metrics::human_bytes(container.memory_limit),
                container.restarts,
                truncate(&container.ports.join(","), 50)
            );
        }
        println!(
            "\nDocker {} at {}",
            probe.server_version.unwrap_or_else(|| "?".into()),
            probe.endpoint
        );
    }
    Ok(())
}

async fn stats(cli: &crate::args::Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let client = connect_client(&context.config).await?;
    let probe = client.probe().await;
    if !probe.available {
        anyhow::bail!("{}", probe.message);
    }
    let mut containers = client.containers(true).await?;
    client
        .fill_metrics(&mut containers, Duration::from_millis(20))
        .await;
    if format == Format::Json {
        print_json(&containers)?;
    } else {
        println!(
            "{:<24} {:>7} {:>12} {:>12} {:>10} {:>10}",
            "NAME", "CPU%", "MEM USED", "MEM LIMIT", "NET RX", "NET TX"
        );
        for container in &containers {
            println!(
                "{:<24} {:>7.2} {:>12} {:>12} {:>10} {:>10}",
                truncate(&container.name, 24),
                container.cpu_percent,
                trics_lens::metrics::human_bytes(container.memory_used),
                trics_lens::metrics::human_bytes(container.memory_limit),
                trics_lens::metrics::human_bytes(container.network_rx),
                trics_lens::metrics::human_bytes(container.network_tx)
            );
        }
    }
    Ok(())
}

async fn watch(cli: &crate::args::Cli, interval: u64) -> anyhow::Result<()> {
    let context = Context::load(std::env::current_dir()?, false)?;
    let client = connect_client(&context.config).await?;
    let interval = interval.clamp(1, 60);
    loop {
        let probe = client.probe().await;
        if !probe.available {
            anyhow::bail!("{}", probe.message);
        }
        let mut containers = client.containers(true).await?;
        client
            .fill_metrics(&mut containers, Duration::from_millis(20))
            .await;
        if cli.format == Some(Format::Json) || cli.json {
            print_json(&containers)?;
        } else {
            print!("\x1b[2J\x1b[H");
            println!("TRICS Lens — refresh {interval}s — Ctrl+C to stop\n");
            println!(
                "{:<24} {:<9} {:>7} {:>10} {:>10} {:>8}",
                "NAME", "STATE", "CPU%", "MEM", "LIMIT", "RESTARTS"
            );
            for container in &containers {
                println!(
                    "{:<24} {:<9} {:>7.2} {:>10} {:>10} {:>8}",
                    truncate(&container.name, 24),
                    truncate(&container.state, 9),
                    container.cpu_percent,
                    trics_lens::metrics::human_bytes(container.memory_used),
                    trics_lens::metrics::human_bytes(container.memory_limit),
                    container.restarts
                );
            }
            println!(
                "\n{} container(s); no Docker state is modified.",
                containers.len()
            );
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
        }
    }
    Ok(())
}

async fn logs(
    cli: &crate::args::Cli,
    container: &str,
    tail: usize,
    follow: bool,
    output: Option<&str>,
) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let client = connect_client(&context.config).await?;
    if !client.probe().await.available {
        anyhow::bail!("Docker daemon unavailable; cannot read logs");
    }
    let mut writer: Option<std::fs::File> = match output {
        Some(path) => {
            Some(std::fs::File::create(path).with_context(|| format!("create log file {path}"))?)
        }
        None => None,
    };
    if follow {
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        let container_name = container.to_string();
        let follow_client = client;
        let task = tokio::spawn(async move {
            if let Err(error) = follow_client
                .follow_logs(&container_name, tail, sender)
                .await
            {
                eprintln!("log stream error: {error}");
            }
        });
        loop {
            tokio::select! {
                line = receiver.recv() => {
                    match line {
                        Some(line) => {
                            if format == Format::Json {
                                println!("{}", serde_json::to_string(&line)?);
                            } else {
                                println!("{}", line.line);
                            }
                            if let Some(file) = writer.as_mut() {
                                use std::io::Write;
                                writeln!(file, "{}", line.line)?;
                            }
                        }
                        None => break,
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    task.abort();
                    break;
                }
            }
        }
        return Ok(());
    }
    let lines = client.logs(container, tail).await?;
    if format == Format::Json {
        print_json(&lines)?;
    } else {
        for line in &lines {
            println!("{}", line.line);
        }
    }
    if let Some(file) = writer.as_mut() {
        use std::io::Write;
        for line in &lines {
            writeln!(file, "{}", line.line)?;
        }
    }
    Ok(())
}

async fn images(cli: &crate::args::Cli, layers: bool) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let client = connect_client(&context.config).await?;
    if !client.probe().await.available {
        anyhow::bail!("Docker daemon unavailable; cannot list images");
    }
    let images = client.images(layers).await?;
    if format == Format::Json {
        print_json(&images)?;
    } else {
        for image in &images {
            println!(
                "{:<20} {:>10}  {}",
                image.id,
                trics_lens::metrics::human_bytes(image.size),
                if image.tags.is_empty() {
                    "<none>".to_string()
                } else {
                    image.tags.join(", ")
                }
            );
        }
    }
    Ok(())
}

async fn image(cli: &crate::args::Cli, command: ImageCommand) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let client = connect_client(&context.config).await?;
    if !client.probe().await.available {
        anyhow::bail!("Docker daemon unavailable; cannot inspect images");
    }
    match command {
        ImageCommand::Inspect { image } | ImageCommand::Layers { image } => {
            let record = client.image_by_reference(&image).await?;
            if format == Format::Json {
                print_json(&record)?;
            } else {
                println!("image:      {}", record.tags.join(", "));
                println!("id:         {}", record.id);
                println!(
                    "size:       {}",
                    trics_lens::metrics::human_bytes(record.size)
                );
                println!(
                    "base image: {}",
                    record
                        .base_image
                        .as_deref()
                        .unwrap_or("unknown (not encoded in image metadata)")
                );
                println!(
                    "user:       {}",
                    record
                        .user
                        .as_deref()
                        .unwrap_or("image default (often root)")
                );
                println!("entrypoint: {}", record.entrypoint.as_deref().unwrap_or(""));
                println!("command:    {}", record.command.as_deref().unwrap_or(""));
                if !record.layers.is_empty() {
                    println!("\nlayers: {}", record.layers.len());
                    for layer in &record.layers {
                        println!(
                            "  {:>3} {:<14} {:>10}  {}",
                            layer.index,
                            layer.id,
                            trics_lens::metrics::human_bytes(layer.size),
                            layer.created_by.as_deref().unwrap_or("")
                        );
                    }
                }
            }
        }
        ImageCommand::Compare { left, right } => {
            let left_record = client.image_by_reference(&left).await?;
            let right_record = client.image_by_reference(&right).await?;
            let left_ids: std::collections::HashSet<&str> = left_record
                .layers
                .iter()
                .map(|layer| layer.id.as_str())
                .collect();
            let right_ids: std::collections::HashSet<&str> = right_record
                .layers
                .iter()
                .map(|layer| layer.id.as_str())
                .collect();
            let added: Vec<&str> = right_ids.difference(&left_ids).copied().collect();
            let removed: Vec<&str> = left_ids.difference(&right_ids).copied().collect();
            let difference = right_record.size as i64 - left_record.size as i64;
            if format == Format::Json {
                print_json(&serde_json::json!({
                    "left": left_record,
                    "right": right_record,
                    "size_delta_bytes": difference,
                    "added_layers": added,
                    "removed_layers": removed,
                }))?;
            } else {
                println!(
                    "{} ({}) -> {} ({})",
                    left,
                    trics_lens::metrics::human_bytes(left_record.size),
                    right,
                    trics_lens::metrics::human_bytes(right_record.size)
                );
                println!(
                    "size delta: {:+} bytes ({})",
                    difference,
                    trics_lens::metrics::human_bytes(difference.unsigned_abs())
                );
                println!(
                    "layers: {} -> {}",
                    left_record.layers.len(),
                    right_record.layers.len()
                );
                println!(
                    "added layers:   {}",
                    if added.is_empty() {
                        "none".into()
                    } else {
                        added.join(", ")
                    }
                );
                println!(
                    "removed layers: {}",
                    if removed.is_empty() {
                        "none".into()
                    } else {
                        removed.join(", ")
                    }
                );
                println!("\nLayer ids are compared as reported by Docker; the exact Dockerfile instruction for a layer is only shown where build history records it.");
            }
        }
    }
    Ok(())
}

async fn graph(cli: &crate::args::Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let (files, services) = trics_lens::compose::discover(&context.root.root);
    let containers = match connect_client(&context.config).await {
        Ok(client) if client.probe().await.available => {
            client.containers(true).await.unwrap_or_default()
        }
        _ => Vec::new(),
    };
    let relationships = trics_lens::relationships::build(&services, &containers);
    if format == Format::Json {
        print_json(&serde_json::json!({
            "compose_files": files,
            "services": services,
            "relationships": relationships,
        }))?;
    } else if format == Format::Mermaid {
        print!("{}", trics_lens::relationships::to_mermaid(&relationships));
    } else {
        println!("Compose files: {}", files.join(", "));
        println!("Services: {}", services.len());
        for relationship in relationships {
            println!(
                "  {} --{}--> {}   [{}]",
                relationship.from,
                relationship.kind,
                relationship.to,
                if relationship.configured {
                    "configured"
                } else {
                    "observed"
                }
            );
            println!("      {}", relationship.evidence);
        }
    }
    Ok(())
}

async fn security(cli: &crate::args::Cli) -> anyhow::Result<()> {
    let format = resolved_format(cli.format, cli.json);
    let context = Context::load(std::env::current_dir()?, false)?;
    let client = connect_client(&context.config).await?;
    if !client.probe().await.available {
        anyhow::bail!("Docker daemon unavailable; runtime container security checks require Docker. Guard still analyzes Compose/Dockerfiles offline.");
    }
    let containers = client.containers(true).await?;
    let findings = trics_lens::security_findings(&context.project.id, &containers);
    match format {
        Format::Json => print_json(&findings)?,
        Format::Sarif => print_json(&sarif::to_sarif(&findings, trics_core::VERSION))?,
        _ => {
            human_findings(&findings);
            println!(
                "\n{} open runtime finding(s) across {} container(s).",
                findings
                    .iter()
                    .filter(|finding| finding.status == FindingStatus::Open)
                    .count(),
                containers.len()
            );
        }
    }
    Ok(())
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        value
            .chars()
            .take(max.saturating_sub(1))
            .collect::<String>()
            + "…"
    }
}
