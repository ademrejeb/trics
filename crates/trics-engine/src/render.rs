//! Markdown/HTML rendering of the unified report.

use std::fmt::Write;

use trics_core::models::FindingStatus;
use trics_core::report::Report;

pub fn render_json(report: &Report) -> serde_json::Result<String> {
    serde_json::to_string_pretty(report)
}

pub fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# TRICS engineering report — {}", report.project.name);
    let _ = writeln!(out);
    let _ = writeln!(out, "- Root: `{}`", report.project.root);
    let _ = writeln!(out, "- Generated: {}", report.generated_at.to_rfc3339());
    let _ = writeln!(out, "- Mode: {}", report.mode);
    let _ = writeln!(out, "- Changed files: {}", report.changed_files.len());
    let _ = writeln!(out);
    let _ = writeln!(out, "| Area | Signal |");
    let _ = writeln!(out, "|---|---|");
    let _ = writeln!(
        out,
        "| Atlas | {} files, {} symbols, {} edges, {} cycles |",
        report.atlas.files,
        report.atlas.symbols,
        report.atlas.edges,
        report.atlas.cycles.len()
    );
    let _ = writeln!(
        out,
        "| Lens | {} containers, {} images, {} anomalies, Docker available: {} |",
        report.lens.containers.len(),
        report.lens.images.len(),
        report.lens.anomalies.len(),
        report.lens.available
    );
    let _ = writeln!(
        out,
        "| Guard | {} files scanned, {} secrets, {} dependency packages, OSV available: {} |",
        report.guard.files_scanned,
        report.guard.secrets_found,
        report.guard.dependency_inventory.packages.len(),
        report.guard.osv_available
    );
    let _ = writeln!(
        out,
        "| Findings | {} critical, {} high, {} medium, {} low |",
        report.risk.critical, report.risk.high, report.risk.medium, report.risk.low
    );
    let _ = writeln!(
        out,
        "| Risk index | {} (heuristic) |",
        report
            .risk
            .composite_index
            .map(|value| format!("{value:.1}/100"))
            .unwrap_or_else(|| "n/a".into())
    );
    let _ = writeln!(out);

    if !report.changed_files.is_empty() {
        let _ = writeln!(out, "## Changed files\n");
        for file in &report.changed_files {
            let _ = writeln!(out, "- `{file}`");
        }
        let _ = writeln!(out);
    }

    if let Some(impact) = &report.atlas.impact {
        let _ = writeln!(out, "## Change impact\n");
        let _ = writeln!(
            out,
            "- Direct dependents: {}",
            impact.direct_dependents.len()
        );
        let _ = writeln!(
            out,
            "- Transitive dependents: {}",
            impact.transitive_dependents.len()
        );
        let _ = writeln!(out, "- Affected tests: {}", impact.affected_tests.len());
        let _ = writeln!(
            out,
            "- Affected services: {}",
            impact.affected_services.len()
        );
        if !impact.inferred.is_empty() {
            let _ = writeln!(out, "- Inferred links: {}", impact.inferred.len());
        }
        if !impact.affected_tests.is_empty() {
            let _ = writeln!(out, "\nSuggested tests:\n");
            for test in &impact.affected_tests {
                let _ = writeln!(out, "- `{test}`");
            }
        }
        let _ = writeln!(out);
    }

    if !report.atlas.cycles.is_empty() {
        let _ = writeln!(out, "## Dependency cycles\n");
        for cycle in &report.atlas.cycles {
            let _ = writeln!(
                out,
                "- **{:?}** {} — {}",
                cycle.severity,
                cycle.files.join(" → "),
                cycle.explanation
            );
        }
        let _ = writeln!(out);
    }
    if !report.atlas.violations.is_empty() {
        let _ = writeln!(out, "## Architecture violations\n");
        for violation in &report.atlas.violations {
            let _ = writeln!(
                out,
                "- **{:?}** {} → {} — {}",
                violation.severity,
                violation.source_file,
                violation.target_file,
                violation.description
            );
        }
        let _ = writeln!(out);
    }
    if !report.atlas.hotspots.is_empty() {
        let _ = writeln!(out, "## High-impact components\n");
        let _ = writeln!(out, "| Component | Score | In | Transitive dependents |");
        let _ = writeln!(out, "|---|---|---|---|");
        for hotspot in report.atlas.hotspots.iter().take(10) {
            let _ = writeln!(
                out,
                "| `{}` | {:.1} | {} | {} |",
                hotspot.path, hotspot.score, hotspot.in_degree, hotspot.transitive_dependents
            );
        }
        let _ = writeln!(out);
    }

    if !report.lens.containers.is_empty() {
        let _ = writeln!(out, "## Docker containers\n");
        let _ = writeln!(out, "| Container | State | CPU % | Memory | Restarts |");
        let _ = writeln!(out, "|---|---|---|---|---|");
        for container in &report.lens.containers {
            let _ = writeln!(
                out,
                "| {} | {} | {:.1} | {} / {} | {} |",
                container.name,
                container.state,
                container.cpu_percent,
                human(container.memory_used),
                human(container.memory_limit),
                container.restarts
            );
        }
        let _ = writeln!(out);
    }
    if !report.lens.anomalies.is_empty() {
        let _ = writeln!(out, "## Container anomalies\n");
        for anomaly in &report.lens.anomalies {
            let _ = writeln!(
                out,
                "- **{:?}** `{}` {} — {}",
                anomaly.severity, anomaly.container, anomaly.kind, anomaly.detail
            );
        }
        let _ = writeln!(out);
    }

    let open: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .collect();
    if !open.is_empty() {
        let _ = writeln!(out, "## Findings\n");
        let _ = writeln!(
            out,
            "| Severity | Confidence | Engine | Rule | Location | Title |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|");
        for finding in open {
            let _ = writeln!(
                out,
                "| {:?} | {:?} | {} | `{}` | {} | {} |",
                finding.severity,
                finding.confidence,
                finding.engine.as_str(),
                finding.rule_id,
                location(finding),
                finding.title.replace('|', "\\|")
            );
        }
        let _ = writeln!(out);
    }
    if !report.correlations.is_empty() {
        let _ = writeln!(out, "## Cross-engine correlation\n");
        for correlation in &report.correlations {
            let _ = writeln!(out, "### {}\n", correlation.title);
            let _ = writeln!(out, "{}\n", correlation.description);
            for evidence in &correlation.evidence {
                let _ = writeln!(out, "- {evidence}");
            }
            let _ = writeln!(out);
        }
    }
    let _ = writeln!(out, "## Risk\n");
    let _ = writeln!(out, "{}\n", report.risk.explanation);
    let _ = writeln!(out, "| Component | Raw | Weight | Contribution |");
    let _ = writeln!(out, "|---|---|---|---|");
    for component in &report.risk.components {
        let _ = writeln!(
            out,
            "| {} | {:.1} | {:.1} | {:.1} |",
            component.name, component.raw, component.weight, component.contribution
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Recommended actions\n");
    for action in &report.actions {
        let _ = writeln!(
            out,
            "- **{}** {} — {}",
            action.priority, action.title, action.detail
        );
    }
    let _ = writeln!(out);
    if !report.engine_errors.is_empty() {
        let _ = writeln!(out, "## Engine errors\n");
        for error in &report.engine_errors {
            let _ = writeln!(out, "- **{}**: {}", error.engine, error.message);
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "## Limitations\n");
    for limitation in &report.limitations {
        let _ = writeln!(out, "- {limitation}");
    }
    out
}

fn location(finding: &trics_core::models::Finding) -> String {
    match (&finding.file_path, finding.line) {
        (Some(path), Some(line)) => format!("`{path}:{line}`"),
        (Some(path), None) => format!("`{path}`"),
        _ => finding.scope.clone().unwrap_or_else(|| "project".into()),
    }
}

fn human(bytes: u64) -> String {
    trics_lens::metrics::human_bytes(bytes)
}

pub fn render_html(report: &Report) -> String {
    let markdown = render_markdown(report);
    let mut body = String::new();
    let mut in_table = false;
    let mut in_list = false;
    for line in markdown.lines() {
        if let Some(title) = line.strip_prefix("# ") {
            close_list(&mut body, &mut in_list);
            let _ = writeln!(body, "<h1>{}</h1>", escape(title));
        } else if let Some(title) = line.strip_prefix("## ") {
            close_list(&mut body, &mut in_list);
            close_table(&mut body, &mut in_table);
            let _ = writeln!(body, "<h2>{}</h2>", escape(title));
        } else if let Some(title) = line.strip_prefix("### ") {
            close_list(&mut body, &mut in_list);
            close_table(&mut body, &mut in_table);
            let _ = writeln!(body, "<h3>{}</h3>", escape(title));
        } else if line.starts_with('|') {
            close_list(&mut body, &mut in_list);
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            if cells
                .iter()
                .all(|cell| cell.chars().all(|ch| ch == '-' || ch == ':'))
            {
                continue;
            }
            if !in_table {
                body.push_str("<table>\n");
                in_table = true;
                body.push_str("<tr>");
                for cell in cells {
                    let _ = write!(body, "<th>{}</th>", escape(cell));
                }
                body.push_str("</tr>\n");
            } else {
                body.push_str("<tr>");
                for cell in cells {
                    let _ = write!(body, "<td>{}</td>", inline(cell));
                }
                body.push_str("</tr>\n");
            }
        } else if let Some(item) = line.strip_prefix("- ") {
            close_table(&mut body, &mut in_table);
            if !in_list {
                body.push_str("<ul>\n");
                in_list = true;
            }
            let _ = writeln!(body, "<li>{}</li>", inline(item));
        } else if line.trim().is_empty() {
            continue;
        } else {
            close_list(&mut body, &mut in_list);
            close_table(&mut body, &mut in_table);
            let _ = writeln!(body, "<p>{}</p>", inline(line));
        }
    }
    close_list(&mut body, &mut in_list);
    close_table(&mut body, &mut in_table);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>TRICS report — {}</title><style>body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;line-height:1.5}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.35rem .5rem;text-align:left;vertical-align:top}}code{{background:#f2f2f2;padding:.1rem .25rem}}h2{{margin-top:2rem}}</style></head><body>{}</body></html>",
        escape(&report.project.name),
        body
    )
}

fn close_list(body: &mut String, in_list: &mut bool) {
    if *in_list {
        body.push_str("</ul>\n");
        *in_list = false;
    }
}
fn close_table(body: &mut String, in_table: &mut bool) {
    if *in_table {
        body.push_str("</table>\n");
        *in_table = false;
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn inline(text: &str) -> String {
    let mut html = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        html.push_str(&escape(&rest[..start]));
        let after = &rest[start + 1..];
        if let Some(end) = after.find('`') {
            let _ = write!(html, "<code>{}</code>", escape(&after[..end]));
            rest = &after[end + 1..];
        } else {
            html.push_str(&escape(&rest[start..]));
            rest = "";
            break;
        }
    }
    html.push_str(&escape(rest));
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::Project;
    use trics_core::report::*;

    fn empty_report() -> Report {
        Report {
            version: "0.1.0".into(),
            project: Project {
                id: "p".into(),
                name: "demo".into(),
                root: "/tmp/demo".into(),
                description: String::new(),
                created_at: trics_core::models::now(),
                updated_at: trics_core::models::now(),
                last_indexed_at: None,
                last_analysis_at: None,
            },
            generated_at: trics_core::models::now(),
            mode: "full".into(),
            changed_files: vec![],
            atlas: AtlasSummary::default(),
            lens: LensSummary::default(),
            guard: GuardSummary::default(),
            findings: vec![],
            correlations: vec![],
            risk: RiskSummary {
                explanation: "heuristic".into(),
                ..Default::default()
            },
            actions: vec![],
            limitations: vec!["limited".into()],
            engine_errors: vec![],
        }
    }

    #[test]
    fn markdown_and_html_include_sections() {
        let report = empty_report();
        let markdown = render_markdown(&report);
        assert!(markdown.contains("# TRICS engineering report"));
        assert!(markdown.contains("## Limitations"));
        let html = render_html(&report);
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("<h2>Limitations</h2>"));
    }

    #[test]
    fn html_escapes_untrusted_content() {
        let mut report = empty_report();
        report.project.name = "<script>alert(1)</script>".into();
        let html = render_html(&report);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn json_round_trips() {
        let report = empty_report();
        let json = render_json(&report).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["project"]["name"], "demo");
    }
}
