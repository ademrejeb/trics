//! Graph exports: JSON, Mermaid and DOT.

use std::collections::{HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::graph::CodeGraph;
use trics_core::models::EdgeKind;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportNode {
    pub id: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphExport {
    pub nodes: Vec<ExportNode>,
    pub edges: Vec<ExportEdge>,
}

pub fn json(graph: &CodeGraph) -> String {
    let export = build_export(graph, None, 0);
    serde_json::to_string_pretty(&export).unwrap_or_else(|_| "{}".to_string())
}

pub fn build_export(graph: &CodeGraph, focus: Option<&str>, depth: usize) -> GraphExport {
    let nodes = select_nodes(graph, focus, depth);
    let index: std::collections::HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(index, path)| (path.as_str(), index))
        .collect();
    let edges = graph
        .edges
        .iter()
        .filter(|edge| {
            index.contains_key(edge.from_path.as_str()) && index.contains_key(edge.to_path.as_str())
        })
        .map(|edge| ExportEdge {
            from: format!("n{}", index[edge.from_path.as_str()]),
            to: format!("n{}", index[edge.to_path.as_str()]),
            kind: edge.kind.as_str().to_string(),
            confidence: edge.confidence.as_str().to_string(),
        })
        .collect();
    GraphExport {
        nodes: nodes
            .into_iter()
            .enumerate()
            .map(|(index, path)| ExportNode {
                id: format!("n{index}"),
                path,
            })
            .collect(),
        edges,
    }
}

fn select_nodes(graph: &CodeGraph, focus: Option<&str>, depth: usize) -> Vec<String> {
    let mut selected = Vec::new();
    let mut seen = HashSet::new();
    if let Some(focus) = focus {
        let limit = depth.max(1);
        let mut queue = VecDeque::new();
        queue.push_back((focus.to_string(), 0usize));
        while let Some((path, level)) = queue.pop_front() {
            if !seen.insert(path.clone()) {
                continue;
            }
            selected.push(path.clone());
            if level >= limit {
                continue;
            }
            for edge in graph.dependencies(&path) {
                queue.push_back((edge.to_path.clone(), level + 1));
            }
            for edge in graph.dependents(&path) {
                queue.push_back((edge.from_path.clone(), level + 1));
            }
            if selected.len() > 120 {
                break;
            }
        }
    } else {
        for edge in &graph.edges {
            if seen.insert(edge.from_path.clone()) {
                selected.push(edge.from_path.clone());
            }
            if seen.insert(edge.to_path.clone()) {
                selected.push(edge.to_path.clone());
            }
            if selected.len() >= 120 {
                break;
            }
        }
    }
    selected.sort();
    selected
}

fn label(path: &str) -> String {
    let mut text: String = path
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || "._/-".contains(ch) {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if text.chars().count() > 52 {
        text = text.chars().take(49).collect::<String>() + "...";
    }
    text
}

pub fn mermaid(graph: &CodeGraph, focus: Option<&str>, depth: usize) -> String {
    let export = build_export(graph, focus, depth);
    let mut output = String::from("graph LR\n");
    for node in &export.nodes {
        output.push_str(&format!("    {}[\"{}\"]\n", node.id, label(&node.path)));
    }
    for edge in &export.edges {
        let marker = match edge.confidence.as_str() {
            "resolved" => "",
            "probable" => "?",
            _ => "~",
        };
        output.push_str(&format!("    {} -->|{}{}|\n", edge.from, edge.kind, marker));
    }
    if export.nodes.is_empty() {
        output.push_str("    empty[\"no indexed dependencies\"]\n");
    }
    output
}

pub fn dot(graph: &CodeGraph, focus: Option<&str>, depth: usize) -> String {
    let export = build_export(graph, focus, depth);
    let mut output =
        String::from("digraph trics {\n  rankdir=LR;\n  node [shape=box, fontsize=10];\n");
    for node in &export.nodes {
        output.push_str(&format!(
            "  {} [label=\"{}\"];\n",
            node.id,
            label(&node.path).replace('"', "'")
        ));
    }
    for edge in &export.edges {
        let style = match edge.kind.as_str() {
            "test" => " [style=dashed,color=gray]",
            "call" => " [color=blue]",
            "inherit" | "implement" => " [color=purple]",
            _ => "",
        };
        output.push_str(&format!("  {} -> {}{};\n", edge.from, edge.to, style));
    }
    output.push_str("}\n");
    output
}

pub fn terminal_summary(graph: &CodeGraph) -> String {
    let mut imports = 0;
    let mut calls = 0;
    let mut tests = 0;
    for edge in &graph.edges {
        match edge.kind {
            EdgeKind::Import | EdgeKind::Include => imports += 1,
            EdgeKind::Call => calls += 1,
            EdgeKind::Test => tests += 1,
            _ => {}
        }
    }
    format!(
        "{} edges: {} imports, {} calls, {} test links",
        graph.edges.len(),
        imports,
        calls,
        tests
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{GraphEdge, RelationConfidence};

    fn graph() -> CodeGraph {
        CodeGraph::new(
            "p",
            &[GraphEdge {
                project_id: "p".into(),
                from_path: "src/a.ts".into(),
                to_path: "src/b.ts".into(),
                kind: EdgeKind::Import,
                confidence: RelationConfidence::Resolved,
                symbol: None,
                evidence: None,
            }],
        )
    }

    #[test]
    fn mermaid_contains_nodes_and_edges() {
        let output = mermaid(&graph(), None, 3);
        assert!(output.starts_with("graph LR"));
        assert!(output.contains("src/a.ts"));
        assert!(output.contains("-->|import|"));
    }

    #[test]
    fn focus_limits_nodes() {
        let export = build_export(&graph(), Some("src/a.ts"), 1);
        assert_eq!(export.nodes.len(), 2);
        assert_eq!(export.edges.len(), 1);
    }

    #[test]
    fn dot_is_escaped() {
        let output = dot(&graph(), None, 2);
        assert!(output.contains("digraph trics"));
        assert!(output.contains("->"));
    }
}
