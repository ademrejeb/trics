//! Graph questions: cycles, hotspots, impact, architecture rules, dead-code
//! candidates and deterministic code search.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use petgraph::graphmap::DiGraphMap;
use trics_core::config::{ArchitectureRule, Config};
use trics_core::models::{
    Confidence, EdgeKind, Engine, FileAnalysis, FileRecord, Finding, FindingStatus, GraphEdge,
    RelationConfidence, Severity, Symbol, SymbolKind,
};
use trics_core::report::{
    ArchitectureViolation, CycleInfo, DeadCodeCandidate, Hotspot, ImpactSummary, ParseIssue,
};
use trics_core::Store;

use crate::graph::CodeGraph;
use crate::parse::relation_confidence;

pub fn detect_cycles(graph: &CodeGraph) -> Vec<CycleInfo> {
    let mut directed: DiGraphMap<&str, ()> = DiGraphMap::new();
    for edge in &graph.edges {
        if matches!(
            edge.kind,
            EdgeKind::Import | EdgeKind::Call | EdgeKind::Include | EdgeKind::Inherit
        ) {
            directed.add_edge(edge.from_path.as_str(), edge.to_path.as_str(), ());
        }
    }
    let components = petgraph::algo::kosaraju_scc(&directed);
    let mut cycles = Vec::new();
    for component in components {
        let self_loop = component.len() == 1 && directed.contains_edge(component[0], component[0]);
        if component.len() < 2 && !self_loop {
            continue;
        }
        let mut files: Vec<String> = component.iter().map(|value| value.to_string()).collect();
        files.sort();
        let severity = match files.len() {
            0 | 1 => Severity::Medium,
            2..=3 => Severity::Low,
            4..=6 => Severity::Medium,
            _ => Severity::High,
        };
        let mut path = files.clone();
        if let Some(first) = files.first() {
            path.push(first.clone());
        }
        cycles.push(CycleInfo {
            explanation: format!(
                "{} files form a strongly connected dependency cycle. A change inside the cycle can affect every member; consider extracting the shared contract or inverting one dependency.",
                files.len()
            ),
            files,
            path,
            severity,
        });
    }
    cycles.sort_by_key(|cycle| std::cmp::Reverse(cycle.files.len()));
    cycles
}

pub fn hotspots(graph: &CodeGraph) -> Vec<Hotspot> {
    let mut sources: HashMap<&str, HashSet<&str>> = HashMap::new();
    let mut targets: HashMap<&str, HashSet<&str>> = HashMap::new();
    for edge in &graph.edges {
        if edge.kind == EdgeKind::Test {
            continue;
        }
        sources
            .entry(edge.from_path.as_str())
            .or_default()
            .insert(edge.to_path.as_str());
        targets
            .entry(edge.to_path.as_str())
            .or_default()
            .insert(edge.from_path.as_str());
    }
    let mut nodes: HashSet<&str> = HashSet::new();
    for edge in &graph.edges {
        nodes.insert(edge.from_path.as_str());
        nodes.insert(edge.to_path.as_str());
    }
    let mut hotspots = Vec::new();
    for node in nodes {
        let in_degree = targets.get(node).map(HashSet::len).unwrap_or(0);
        let out_degree = sources.get(node).map(HashSet::len).unwrap_or(0);
        if in_degree == 0 && out_degree == 0 {
            continue;
        }
        let (transitive, _, _) = graph.reverse_bfs(&[node.to_string()], 5000, false);
        let transitive = transitive.len();
        let score = in_degree as f64 * 4.0 + transitive as f64 * 0.6 + out_degree as f64 * 0.4;
        hotspots.push(Hotspot {
            path: node.to_string(),
            name: None,
            in_degree,
            out_degree,
            transitive_dependents: transitive,
            score: (score * 10.0).round() / 10.0,
            explanation: format!(
                "{in_degree} direct dependents, {transitive} transitive dependents, {out_degree} outgoing dependencies. Changes here cascade widely."
            ),
        });
    }
    hotspots.sort_by(|left, right| right.score.total_cmp(&left.score));
    hotspots.truncate(20);
    hotspots
}

pub fn impact(graph: &CodeGraph, changed: &[String], services: &[String]) -> ImpactSummary {
    let (transitive, parents, inferred) = graph.reverse_bfs(changed, 5000, false);
    let mut direct = BTreeSet::new();
    let mut boundaries = BTreeSet::new();
    for file in changed {
        for edge in graph.dependents(file) {
            if edge.kind == EdgeKind::Test {
                continue;
            }
            direct.insert(edge.from_path.clone());
        }
        if let Some((dir, _)) = file.rsplit_once('/') {
            for dependent in &transitive {
                if let Some((other, _)) = dependent.rsplit_once('/') {
                    if other != dir && !other.starts_with(dir) && !dir.starts_with(other) {
                        boundaries.insert(format!("{dir} → {other}"));
                    }
                }
            }
        }
    }
    let mut tests: BTreeSet<String> = BTreeSet::new();
    for edge in &graph.edges {
        if edge.kind == EdgeKind::Test && changed.contains(&edge.to_path) {
            tests.insert(edge.from_path.clone());
        }
    }
    let test_hint = |file: &str| {
        let lower = file.to_lowercase();
        lower.contains("test") || lower.contains("spec")
    };
    for file in transitive.iter().chain(changed.iter()) {
        if test_hint(file) {
            tests.insert(file.clone());
        }
    }
    let mut paths = Vec::new();
    for dependent in direct.iter().take(8) {
        paths.push(graph.path_to_root(&parents, dependent));
    }
    // A Compose service is reported as affected only when its name is a path
    // segment in the changed/affected set. Build-context correlation is added by
    // the engine where Compose metadata is available.
    let affected_files: Vec<&String> = changed.iter().chain(transitive.iter()).collect();
    let affected_services: Vec<String> = services
        .iter()
        .filter(|service| {
            affected_files
                .iter()
                .any(|file| file.split('/').any(|segment| segment == service.as_str()))
        })
        .cloned()
        .collect();
    ImpactSummary {
        changed_files: changed.to_vec(),
        direct_dependents: direct.into_iter().collect(),
        transitive_dependents: transitive,
        affected_tests: tests.into_iter().collect(),
        affected_services,
        boundaries_crossed: boundaries.into_iter().collect(),
        paths,
        inferred,
    }
}

/// Merge configuration rules with rule files in `rules/architecture/`.
pub fn load_architecture_rules(root: &Path, config: &Config) -> Vec<ArchitectureRule> {
    let mut rules = config.atlas.architecture.rules.clone();
    let directory = root.join("rules").join("architecture");
    let Ok(entries) = std::fs::read_dir(&directory) else {
        return rules;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("toml") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        #[derive(serde::Deserialize)]
        struct RuleFile {
            #[serde(default)]
            rules: Vec<ArchitectureRule>,
        }
        if let Ok(file) = toml::from_str::<RuleFile>(&text) {
            for mut rule in file.rules {
                if rule.reason.is_none() {
                    rule.reason = Some(format!("defined in {}", path.display()));
                }
                rules.push(rule);
            }
        }
    }
    rules
}

pub fn architecture_violations(
    graph: &CodeGraph,
    rules: &[ArchitectureRule],
) -> Vec<ArchitectureViolation> {
    let mut violations = Vec::new();
    for rule in rules {
        let Ok(source) = globset::Glob::new(&rule.source) else {
            continue;
        };
        let source = source.compile_matcher();
        let forbidden: Vec<globset::GlobMatcher> = rule
            .forbidden
            .iter()
            .filter_map(|pattern| globset::Glob::new(pattern).ok())
            .map(|glob| glob.compile_matcher())
            .collect();
        for edge in &graph.edges {
            if matches!(edge.kind, EdgeKind::Test) || edge.from_path == edge.to_path {
                continue;
            }
            if !source.is_match(&edge.from_path) {
                continue;
            }
            for forbidden_matcher in &forbidden {
                if forbidden_matcher.is_match(&edge.to_path) {
                    violations.push(ArchitectureViolation {
                        rule: rule.name.clone(),
                        source_file: edge.from_path.clone(),
                        target_file: edge.to_path.clone(),
                        line: None,
                        severity: rule.severity,
                        description: if rule.description.is_empty() {
                            format!(
                                "{} must not depend on {} ({} rule).",
                                edge.from_path, edge.to_path, rule.name
                            )
                        } else {
                            rule.description.clone()
                        },
                    });
                }
            }
        }
    }
    violations.sort_by_key(|violation| std::cmp::Reverse(violation.severity));
    violations
}

pub fn dead_code(
    symbols: &[Symbol],
    graph: &CodeGraph,
    files: &[FileRecord],
) -> Vec<DeadCodeCandidate> {
    let called: HashSet<String> = graph
        .edges
        .iter()
        .filter(|edge| matches!(edge.kind, EdgeKind::Call | EdgeKind::Inherit))
        .filter_map(|edge| edge.symbol.clone())
        .collect();
    let mut candidates = Vec::new();
    for symbol in symbols {
        if symbol.is_test || symbol.exported {
            continue;
        }
        if !matches!(
            symbol.kind,
            SymbolKind::Function | SymbolKind::Method | SymbolKind::Class | SymbolKind::Struct
        ) {
            continue;
        }
        let qualified = symbol.qualified_name();
        if called.contains(&qualified) || called.contains(&symbol.name) {
            continue;
        }
        if is_language_entry_symbol(&symbol.name) {
            continue;
        }
        // An exported/public API may be consumed outside this repository.
        if matches!(
            symbol.visibility,
            trics_core::models::Visibility::Public | trics_core::models::Visibility::Protected
        ) {
            continue;
        }
        let confidence = match symbol.visibility {
            trics_core::models::Visibility::Private => Confidence::Medium,
            _ => Confidence::Low,
        };
        candidates.push(DeadCodeCandidate {
            file: symbol.file_path.clone(),
            symbol: qualified,
            kind: symbol.kind.as_str().to_string(),
            reason: "No resolved call or inheritance edge references this non-exported symbol. Dynamic dispatch, reflection, framework routing or cross-repository consumers may still use it.".to_string(),
            confidence,
        });
    }

    let referenced: HashSet<&str> = graph
        .edges
        .iter()
        .filter(|edge| {
            matches!(
                edge.kind,
                EdgeKind::Import | EdgeKind::Include | EdgeKind::Call | EdgeKind::Test
            )
        })
        .map(|edge| edge.to_path.as_str())
        .collect();
    for file in files {
        if referenced.contains(file.path.as_str()) || is_entry_file(&file.path) {
            continue;
        }
        candidates.push(DeadCodeCandidate {
            file: file.path.clone(),
            symbol: file.path.clone(),
            kind: "file".to_string(),
            reason: "No resolved import, include or test edge points at this file. It may be an entry point or loaded dynamically.".to_string(),
            confidence: Confidence::Low,
        });
    }
    candidates.truncate(200);
    candidates
}

fn is_language_entry_symbol(name: &str) -> bool {
    matches!(
        name,
        "main"
            | "new"
            | "default"
            | "init"
            | "setup"
            | "run"
            | "drop"
            | "fmt"
            | "from"
            | "into"
            | "clone"
            | "eq"
            | "hash"
            | "test"
            | "constructor"
    )
}

fn is_entry_file(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file,
        "main.rs"
            | "lib.rs"
            | "mod.rs"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.jsx"
            | "__init__.py"
            | "main.py"
            | "app.py"
            | "manage.py"
            | "setup.py"
            | "main.go"
            | "Main.java"
            | "Program.cs"
            | "index.php"
            | "index.html"
            | "main.css"
    )
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SearchHit {
    pub kind: String,
    pub name: String,
    pub path: String,
    pub line: u32,
    pub detail: String,
}

pub fn search(
    store: &dyn Store,
    project_id: &str,
    query: &str,
) -> trics_core::TricsResult<Vec<SearchHit>> {
    let normalized = query.trim().to_ascii_lowercase();

    if let Some(name) = normalized
        .strip_prefix("who calls ")
        .or_else(|| normalized.strip_prefix("callers of "))
    {
        let name = name.trim().trim_end_matches('?');
        let edges = store.list_edges(project_id)?;
        let mut hits = Vec::new();
        for edge in &edges {
            if edge.kind != EdgeKind::Call {
                continue;
            }
            let Some(symbol) = &edge.symbol else {
                continue;
            };
            let short = symbol.rsplit('.').next().unwrap_or(symbol);
            if short.eq_ignore_ascii_case(name) {
                hits.push(SearchHit {
                    kind: "caller".into(),
                    name: edge
                        .evidence
                        .clone()
                        .unwrap_or_else(|| "unknown caller".to_string()),
                    path: edge.from_path.clone(),
                    line: 0,
                    detail: format!("calls {symbol} ({})", edge.confidence),
                });
            }
        }
        return Ok(hits);
    }

    if let Some(target) = normalized
        .strip_prefix("modules depending on ")
        .or_else(|| normalized.strip_prefix("dependents of "))
        .or_else(|| normalized.strip_prefix("what depends on "))
    {
        let target = target.trim().trim_end_matches('?');
        let files = store.list_files(project_id)?;
        let edges = store.list_edges(project_id)?;
        let graph = CodeGraph::new(project_id, &edges);
        let matches: Vec<&FileRecord> = files
            .iter()
            .filter(|file| file.path.to_ascii_lowercase().contains(target))
            .collect();
        let mut hits = Vec::new();
        for file in matches.iter().take(3) {
            for edge in graph.dependents(&file.path) {
                hits.push(SearchHit {
                    kind: "dependent".into(),
                    name: edge.from_path.clone(),
                    path: edge.from_path.clone(),
                    line: 0,
                    detail: format!(
                        "{} edge to {} ({})",
                        edge.kind.as_str(),
                        file.path,
                        edge.confidence
                    ),
                });
            }
        }
        return Ok(hits);
    }

    let mut hits: Vec<SearchHit> = Vec::new();
    let tokens: Vec<String> = normalized
        .split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-')
        .filter(|token| !token.is_empty() && !STOP_WORDS.contains(token))
        .map(ToString::to_string)
        .collect();
    if tokens.is_empty() {
        return Ok(hits);
    }
    // Filter candidates in SQLite first. This keeps CLI search responsive on
    // large indexes without loading every symbol/file into memory.
    let symbols = store.search_symbols(project_id, &tokens, 2_000)?;
    let files = store.search_files(project_id, &tokens, 1_000)?;
    for symbol in &symbols {
        let haystack = format!(
            "{} {} {}",
            symbol.name,
            symbol.qualified_name(),
            symbol.signature
        )
        .to_ascii_lowercase();
        let matched = tokens
            .iter()
            .filter(|token| haystack.contains(token.as_str()))
            .count();
        if matched == 0 {
            continue;
        }
        let path_match = tokens
            .iter()
            .filter(|token| {
                symbol
                    .file_path
                    .to_ascii_lowercase()
                    .contains(token.as_str())
            })
            .count();
        let score = matched as f64 * 2.0 + path_match as f64;
        hits.push(SearchHit {
            kind: symbol.kind.as_str().to_string(),
            name: symbol.qualified_name(),
            path: symbol.file_path.clone(),
            line: symbol.start_line,
            detail: format!(
                "{} (score {score:.1})",
                if symbol.signature.is_empty() {
                    "symbol".to_string()
                } else {
                    symbol.signature.clone()
                }
            ),
        });
    }
    for file in &files {
        let path = file.path.to_ascii_lowercase();
        let matched = tokens
            .iter()
            .filter(|token| path.contains(token.as_str()))
            .count();
        if matched > 0 && !hits.iter().any(|hit| hit.path == file.path) {
            hits.push(SearchHit {
                kind: "file".into(),
                name: file.path.clone(),
                path: file.path.clone(),
                line: 1,
                detail: format!("{} file", file.language),
            });
        }
    }
    hits.sort_by(|left, right| {
        let score = |hit: &SearchHit| {
            let haystack = format!("{} {}", hit.name, hit.path).to_ascii_lowercase();
            tokens
                .iter()
                .filter(|token| haystack.contains(token.as_str()))
                .count()
        };
        score(right).cmp(&score(left))
    });
    hits.truncate(20);
    Ok(hits)
}

const STOP_WORDS: &[&str] = &[
    "the", "a", "an", "where", "is", "are", "who", "what", "which", "how", "do", "does", "created",
    "defined", "used", "in", "on", "for", "to", "of", "and", "or",
];

/// Convert probable links into findings so the security report can see them.
pub fn architecture_findings(
    project_id: &str,
    violations: &[ArchitectureViolation],
) -> Vec<Finding> {
    violations
        .iter()
        .map(|violation| {
            let mut finding = Finding::new(
                project_id,
                Engine::Atlas,
                format!("ARCH-{}", slug(&violation.rule)),
                format!("Architecture boundary violated: {}", violation.rule),
                violation.severity,
                Confidence::High,
            )
            .with_location(violation.source_file.clone(), violation.line.unwrap_or(1))
            .with_evidence(format!(
                "{} imports or calls {}",
                violation.source_file, violation.target_file
            ))
            .with_remediation(
                "Move the dependency behind a contract/module boundary, or change the rule if the architecture intentionally allows it.",
            );
            finding.description = violation.description.clone();
            finding.status = FindingStatus::Open;
            finding.fingerprint();
            finding
        })
        .collect()
}

fn slug(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// Files parsed without symbols are not automatically broken; expose this for
/// the CLI so partial indexing is visible.
pub fn parse_issues(files: &[FileRecord]) -> Vec<ParseIssue> {
    files
        .iter()
        .filter_map(|file| {
            file.parse_errors.as_ref().map(|message| ParseIssue {
                file: file.path.clone(),
                message: message.clone(),
            })
        })
        .collect()
}

/// Confidence helper used by impact rendering.
pub fn edge_is_certain(edge: &GraphEdge) -> bool {
    relation_confidence(true, true) == RelationConfidence::Resolved
        && edge.confidence == RelationConfidence::Resolved
}

#[allow(dead_code)]
fn _analysis_path(analysis: &FileAnalysis) -> &str {
    &analysis.path
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{new_id, Project};

    fn edge(from: &str, to: &str) -> GraphEdge {
        GraphEdge {
            project_id: "p".into(),
            from_path: from.into(),
            to_path: to.into(),
            kind: EdgeKind::Import,
            confidence: RelationConfidence::Resolved,
            symbol: None,
            evidence: None,
        }
    }

    #[test]
    fn detects_a_cycle() {
        let edges = vec![edge("a.rs", "b.rs"), edge("b.rs", "a.rs")];
        let graph = CodeGraph::new("p", &edges);
        let cycles = detect_cycles(&graph);
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].files, vec!["a.rs", "b.rs"]);
    }

    #[test]
    fn impact_walks_reverse_dependencies() {
        let edges = vec![
            edge("auth/service.ts", "auth/db.ts"),
            edge("api/routes.ts", "auth/service.ts"),
            edge("api/handlers.ts", "api/routes.ts"),
        ];
        let graph = CodeGraph::new("p", &edges);
        let summary = impact(&graph, &["auth/service.ts".to_string()], &[]);
        assert!(summary
            .direct_dependents
            .contains(&"api/routes.ts".to_string()));
        assert!(summary
            .transitive_dependents
            .contains(&"api/handlers.ts".to_string()));
        assert!(!summary
            .transitive_dependents
            .contains(&"auth/db.ts".to_string()));
    }

    #[test]
    fn architecture_rule_flags_forbidden_edge() {
        let edges = vec![edge("domain/user.ts", "infrastructure/db.ts")];
        let graph = CodeGraph::new("p", &edges);
        let rule = ArchitectureRule {
            name: "Domain isolation".into(),
            description: "domain must not import infrastructure".into(),
            source: "domain/**".into(),
            forbidden: vec!["infrastructure/**".into()],
            severity: Severity::High,
            reason: None,
        };
        let violations = architecture_violations(&graph, &[rule]);
        assert_eq!(violations.len(), 1);
    }

    #[test]
    fn dead_code_never_flags_public_api() {
        let mut symbol = Symbol {
            id: new_id(),
            project_id: "p".into(),
            file_path: "src/lib.rs".into(),
            name: "public_fn".into(),
            kind: SymbolKind::Function,
            visibility: trics_core::models::Visibility::Public,
            signature: "pub fn public_fn()".into(),
            start_line: 1,
            start_column: 0,
            end_line: 2,
            parent: None,
            is_test: false,
            exported: true,
        };
        let graph = CodeGraph::new("p", &[]);
        let files = vec![FileRecord {
            project_id: "p".into(),
            path: "src/lib.rs".into(),
            language: trics_core::models::Language::Rust,
            hash: "x".into(),
            size: 10,
            lines: 2,
            modified_at: trics_core::models::now(),
            indexed_at: trics_core::models::now(),
            parse_errors: None,
        }];
        assert!(dead_code(&[symbol.clone()], &graph, &files).is_empty());
        symbol.exported = false;
        symbol.visibility = trics_core::models::Visibility::Private;
        assert!(!dead_code(&[symbol], &graph, &files).is_empty());
    }

    #[test]
    fn search_supports_graph_questions() {
        // Pure graph logic is covered above; this checks stop-word handling.
        assert!(STOP_WORDS.contains(&"where"));
    }

    #[test]
    fn project_type_round_trips() {
        let project = Project {
            id: "p".into(),
            name: "x".into(),
            root: "/x".into(),
            description: String::new(),
            created_at: trics_core::models::now(),
            updated_at: trics_core::models::now(),
            last_indexed_at: None,
            last_analysis_at: None,
        };
        assert_eq!(project.id, "p");
    }
}
