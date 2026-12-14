//! Pure briefing model, ranking and budget trimming for `trics brief`.
//!
//! Everything here is deterministic and side-effect free: the CLI command loads
//! persisted Atlas/Guard state and hands it in, then prints the resulting
//! envelope. No project code is executed and no scan/index is run.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use trics_atlas::{CodeGraph, SearchHit};
use trics_core::config::ArchitectureRule;
use trics_core::models::{Finding, FindingStatus, GraphEdge, Severity, Symbol};
use trics_core::report::ImpactSummary;

pub const SCHEMA: &str = "trics.brief/v1";
pub const DEFAULT_BUDGET: usize = 1600;
pub const DEFAULT_FILES: usize = 8;

const MAX_ARCHITECTURE: usize = 5;
const MAX_FINDINGS: usize = 8;
const MAX_HOTSPOTS: usize = 5;
const MAX_IMPACT_CHANGED: usize = 12;
const MAX_IMPACT_DIRECT: usize = 12;
const MAX_IMPACT_TRANSITIVE: usize = 20;
const MAX_IMPACT_TESTS: usize = 10;
const MAX_IMPACT_SERVICES: usize = 8;

const STOP_WORDS: &[&str] = &[
    "a",
    "an",
    "the",
    "to",
    "of",
    "in",
    "on",
    "for",
    "with",
    "from",
    "by",
    "at",
    "as",
    "is",
    "are",
    "be",
    "this",
    "that",
    "it",
    "into",
    "and",
    "or",
    "where",
    "who",
    "what",
    "which",
    "how",
    "do",
    "does",
    "used",
    "use",
    "using",
    "about",
    "over",
    "via",
    "add",
    "adds",
    "added",
    "change",
    "changes",
    "changed",
    "fix",
    "fixes",
    "update",
    "updates",
    "implement",
    "create",
    "make",
    "new",
    "feature",
    "task",
    "intent",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Brief {
    pub schema: String,
    pub task: String,
    pub project: BriefProject,
    pub index: BriefIndex,
    pub summary: String,
    pub relevant_files: Vec<RelevantFile>,
    pub impact: BriefImpact,
    pub hotspots: Vec<BriefHotspot>,
    pub findings: Vec<BriefFinding>,
    pub architecture: Vec<BriefArchitecture>,
    pub next_queries: Vec<String>,
    pub warnings: Vec<String>,
    pub truncated: bool,
    pub estimated_tokens: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefProject {
    pub name: String,
    pub root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefIndex {
    pub indexed: bool,
    pub files: usize,
    pub symbols: usize,
    pub edges: usize,
    #[serde(rename = "lastIndexedAt")]
    pub last_indexed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelevantFile {
    pub path: String,
    pub score: f64,
    pub symbols: Vec<SymbolRef>,
    pub why: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolRef {
    pub name: String,
    pub kind: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefImpact {
    pub changed: Vec<String>,
    pub direct: Vec<String>,
    pub transitive: Vec<String>,
    pub tests: Vec<String>,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BriefHotspot {
    pub path: String,
    pub score: f64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefFinding {
    pub severity: String,
    pub rule: String,
    pub file: String,
    pub line: u32,
    pub message: String,
    pub confidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefArchitecture {
    pub rule: String,
    pub severity: String,
    pub source: String,
    pub target: String,
    pub description: String,
}

/// Persisted inputs loaded by the CLI command. Everything is optional/empty-safe
/// so an unindexed project still produces a valid envelope.
#[derive(Clone)]
pub struct BriefInput {
    pub project_id: String,
    pub task: String,
    pub project_name: String,
    pub project_root: String,
    pub last_indexed_at: Option<String>,
    pub budget: usize,
    pub max_files: usize,
    pub file_paths: Vec<String>,
    pub symbols: Vec<Symbol>,
    pub edges: Vec<GraphEdge>,
    pub search_hits: Vec<SearchHit>,
    pub changed_files: Vec<String>,
    pub services: Vec<String>,
    pub findings: Vec<Finding>,
    pub architecture_rules: Vec<ArchitectureRule>,
}

#[derive(Default)]
struct Candidate {
    score: f64,
    symbols: Vec<SymbolRef>,
    why: Vec<String>,
}

/// Build a compact, deterministic briefing from persisted state.
pub fn build_brief(input: BriefInput) -> Brief {
    let budget = if input.budget == 0 {
        DEFAULT_BUDGET
    } else {
        input.budget
    };
    let task = input.task.trim().to_string();
    let file_count = input.file_paths.len();
    let symbol_count = input.symbols.len();
    let edge_count = input.edges.len();
    let project = BriefProject {
        name: input.project_name.clone(),
        root: input.project_root.clone(),
    };
    let index = BriefIndex {
        indexed: file_count > 0,
        files: file_count,
        symbols: symbol_count,
        edges: edge_count,
        last_indexed_at: input.last_indexed_at.clone(),
    };

    if file_count == 0 {
        let brief = Brief {
            schema: SCHEMA.to_string(),
            task,
            project,
            index,
            summary: format!(
                "Atlas index is empty for {} (0 files, 0 symbols, 0 edges); run `trics atlas index .` to build the index before requesting a brief.",
                input.project_name
            ),
            relevant_files: Vec::new(),
            impact: BriefImpact::default(),
            hotspots: Vec::new(),
            findings: Vec::new(),
            architecture: Vec::new(),
            next_queries: Vec::new(),
            warnings: vec!["Atlas index is empty; run `trics atlas index .` first.".to_string()],
            truncated: false,
            estimated_tokens: 0,
        };
        return finalize(brief, budget);
    }

    let tokens = tokenize(&task);
    let graph = CodeGraph::new(&input.project_id, &input.edges);
    let mut degree: HashMap<&str, usize> = HashMap::new();
    for edge in &input.edges {
        *degree.entry(edge.from_path.as_str()).or_default() += 1;
        *degree.entry(edge.to_path.as_str()).or_default() += 1;
    }

    let mut candidates: BTreeMap<String, Candidate> = BTreeMap::new();
    for hit in &input.search_hits {
        if hit.path.trim().is_empty() {
            continue;
        }
        let name_matches = count_matches(&hit.name, &tokens);
        let path_matches = count_matches(&hit.path, &tokens);
        let entry = candidates.entry(hit.path.clone()).or_default();
        if hit.kind == "file" {
            entry.score += path_matches.max(1) as f64;
            push_unique(&mut entry.why, "path token match");
        } else if hit.kind == "caller" || hit.kind == "dependent" {
            entry.score += (name_matches + path_matches).max(1) as f64 * 1.5;
            push_unique(&mut entry.why, "call graph match");
            push_unique_symbol(
                &mut entry.symbols,
                SymbolRef {
                    name: hit.name.clone(),
                    kind: hit.kind.clone(),
                    line: hit.line,
                },
            );
        } else {
            entry.score += (name_matches + path_matches).max(1) as f64 * 2.0;
            push_unique(&mut entry.why, "symbol name match");
            if path_matches > 0 {
                push_unique(&mut entry.why, "path token match");
            }
            push_unique_symbol(
                &mut entry.symbols,
                SymbolRef {
                    name: hit.name.clone(),
                    kind: hit.kind.clone(),
                    line: hit.line,
                },
            );
        }
    }

    // If search found fewer paths than requested, deterministically augment
    // from indexed file paths and symbol names (no embeddings).
    if candidates.len() < input.max_files {
        let mut by_path: HashMap<&str, Vec<&Symbol>> = HashMap::new();
        for symbol in &input.symbols {
            by_path
                .entry(symbol.file_path.as_str())
                .or_default()
                .push(symbol);
        }
        let mut paths: Vec<&String> = input.file_paths.iter().collect();
        paths.sort();
        paths.dedup();
        for path in paths {
            if candidates.contains_key(path) {
                continue;
            }
            let path_matches = count_matches(path, &tokens);
            if path_matches == 0 {
                continue;
            }
            let entry = candidates.entry(path.clone()).or_default();
            entry.score += path_matches as f64;
            push_unique(&mut entry.why, "path token match");
            if let Some(symbols) = by_path.get(path.as_str()) {
                let mut matched: Vec<&Symbol> = symbols
                    .iter()
                    .copied()
                    .filter(|symbol| {
                        count_matches(
                            &format!("{} {}", symbol.name, symbol.qualified_name()),
                            &tokens,
                        ) > 0
                    })
                    .collect();
                matched.sort_by(|left, right| {
                    left.start_line
                        .cmp(&right.start_line)
                        .then_with(|| left.name.cmp(&right.name))
                });
                for symbol in matched {
                    entry.score += 0.5;
                    push_unique(&mut entry.why, "symbol name match");
                    push_unique_symbol(
                        &mut entry.symbols,
                        SymbolRef {
                            name: symbol.qualified_name(),
                            kind: symbol.kind.as_str().to_string(),
                            line: symbol.start_line,
                        },
                    );
                }
            }
        }
    }

    for (path, candidate) in candidates.iter_mut() {
        let degree = degree.get(path.as_str()).copied().unwrap_or(0);
        if degree > 0 {
            candidate.score += (degree as f64 * 0.15).min(4.0);
            push_unique(
                &mut candidate.why,
                &format!("dependency graph node ({degree} edges)"),
            );
        }
    }

    let mut relevant_files: Vec<RelevantFile> = candidates
        .into_iter()
        .map(|(path, mut candidate)| {
            candidate.symbols.sort_by(|left, right| {
                left.line
                    .cmp(&right.line)
                    .then_with(|| left.name.cmp(&right.name))
            });
            RelevantFile {
                path,
                score: round_two(candidate.score),
                symbols: candidate.symbols,
                why: candidate.why,
            }
        })
        .collect();
    relevant_files.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.path.cmp(&right.path))
    });
    if input.max_files == 0 {
        relevant_files.clear();
    } else {
        relevant_files.truncate(input.max_files);
    }

    let mut changed: Vec<String> = Vec::new();
    let mut seen_changed: HashSet<String> = HashSet::new();
    for file in &input.changed_files {
        let file = file.trim();
        if !file.is_empty() && seen_changed.insert(file.to_string()) {
            changed.push(file.to_string());
        }
    }
    let index_paths: HashSet<&str> = input.file_paths.iter().map(String::as_str).collect();
    let projected = changed.is_empty();
    let seeds: Vec<String> = relevant_files
        .iter()
        .map(|file| file.path.clone())
        .collect();
    let impact_summary = if projected {
        if seeds.is_empty() {
            ImpactSummary::default()
        } else {
            trics_atlas::impact(&graph, &seeds, &input.services)
        }
    } else {
        trics_atlas::impact(&graph, &changed, &input.services)
    };

    let mut warnings = Vec::new();
    if projected {
        warnings.push(
            "Impact is an intent-based projection seeded from relevant indexed files, not Git-discovered changes."
                .to_string(),
        );
        if seeds.is_empty() {
            warnings.push("No indexed file matched the task; project impact is empty.".to_string());
        }
    } else {
        let unindexed = changed
            .iter()
            .filter(|file| !index_paths.contains(file.as_str()))
            .count();
        if unindexed > 0 {
            warnings.push(format!(
                "{unindexed} changed file(s) are not present in the Atlas index; impact only covers indexed files."
            ));
        }
    }

    let changed_indexed = changed
        .iter()
        .filter(|file| index_paths.contains(file.as_str()))
        .count();
    let stale_reason = if changed_indexed > 0 {
        Some(format!(
            "{changed_indexed} changed indexed file(s) in the working tree"
        ))
    } else if input.last_indexed_at.is_none() {
        Some("no index timestamp is recorded".to_string())
    } else {
        None
    };
    if let Some(reason) = &stale_reason {
        warnings.push(format!(
            "Atlas index may be stale ({reason}); run `trics atlas index .` to refresh."
        ));
    }

    let direct_set: HashSet<&str> = impact_summary
        .direct_dependents
        .iter()
        .map(String::as_str)
        .collect();
    let transitive_set: HashSet<&str> = impact_summary
        .transitive_dependents
        .iter()
        .map(String::as_str)
        .collect();
    let test_set: HashSet<&str> = impact_summary
        .affected_tests
        .iter()
        .map(String::as_str)
        .collect();
    let changed_set: HashSet<&str> = impact_summary
        .changed_files
        .iter()
        .map(String::as_str)
        .collect();
    for file in &mut relevant_files {
        if changed_set.contains(file.path.as_str()) {
            push_unique(
                &mut file.why,
                if projected {
                    "impact seed (projected)"
                } else {
                    "changed file (Git)"
                },
            );
        }
        if direct_set.contains(file.path.as_str()) {
            push_unique(
                &mut file.why,
                if projected {
                    "direct dependent of projected seed"
                } else {
                    "direct dependent of changed file"
                },
            );
        }
        if transitive_set.contains(file.path.as_str()) {
            push_unique(
                &mut file.why,
                if projected {
                    "transitive dependent of projected seed"
                } else {
                    "transitive dependent of changed file"
                },
            );
        }
        if test_set.contains(file.path.as_str()) {
            push_unique(&mut file.why, "affected test");
        }
    }

    let mut truncated = false;
    let (changed_out, cut) = cap_list(&impact_summary.changed_files, MAX_IMPACT_CHANGED);
    truncated |= cut;
    let (direct_out, cut) = cap_list(&impact_summary.direct_dependents, MAX_IMPACT_DIRECT);
    truncated |= cut;
    let (transitive_out, cut) =
        cap_list(&impact_summary.transitive_dependents, MAX_IMPACT_TRANSITIVE);
    truncated |= cut;
    let (tests_out, cut) = cap_list(&impact_summary.affected_tests, MAX_IMPACT_TESTS);
    truncated |= cut;
    let (services_out, cut) = cap_list(&impact_summary.affected_services, MAX_IMPACT_SERVICES);
    truncated |= cut;
    let impact = BriefImpact {
        changed: changed_out,
        direct: direct_out,
        transitive: transitive_out,
        tests: tests_out,
        services: services_out,
    };

    let relevant_paths: HashSet<&str> = relevant_files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    let mut connected: HashSet<&str> = HashSet::new();
    for edge in &input.edges {
        if relevant_paths.contains(edge.from_path.as_str()) {
            connected.insert(edge.to_path.as_str());
        }
        if relevant_paths.contains(edge.to_path.as_str()) {
            connected.insert(edge.from_path.as_str());
        }
    }
    let mut ranked_hotspots = trics_atlas::hotspots(&graph);
    ranked_hotspots.sort_by(|left, right| {
        let left_priority =
            relevant_paths.contains(left.path.as_str()) || connected.contains(left.path.as_str());
        let right_priority =
            relevant_paths.contains(right.path.as_str()) || connected.contains(right.path.as_str());
        right_priority
            .cmp(&left_priority)
            .then_with(|| right.score.total_cmp(&left.score))
            .then_with(|| left.path.cmp(&right.path))
    });
    let hotspots: Vec<BriefHotspot> = ranked_hotspots
        .into_iter()
        .take(MAX_HOTSPOTS)
        .map(|hotspot| BriefHotspot {
            path: hotspot.path,
            score: round_two(hotspot.score),
            reason: hotspot.explanation,
        })
        .collect();

    let mut open_findings: Vec<&Finding> = input
        .findings
        .iter()
        .filter(|finding| finding.status == FindingStatus::Open)
        .collect();
    open_findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.file_path.cmp(&right.file_path))
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
    let high_critical = open_findings
        .iter()
        .filter(|finding| matches!(finding.severity, Severity::High | Severity::Critical))
        .count();
    let findings: Vec<BriefFinding> = open_findings
        .into_iter()
        .take(MAX_FINDINGS)
        .map(|finding| BriefFinding {
            severity: finding.severity.as_str().to_string(),
            rule: finding.rule_id.clone(),
            file: finding.file_path.clone().unwrap_or_default(),
            line: finding.line.unwrap_or(0),
            message: if finding.title.is_empty() {
                finding.description.clone()
            } else {
                finding.title.clone()
            },
            confidence: finding.confidence.as_str().to_string(),
        })
        .collect();

    let mut violations = trics_atlas::architecture_violations(&graph, &input.architecture_rules);
    violations.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.rule.cmp(&right.rule))
            .then_with(|| left.source_file.cmp(&right.source_file))
            .then_with(|| left.target_file.cmp(&right.target_file))
    });
    let architecture: Vec<BriefArchitecture> = violations
        .into_iter()
        .take(MAX_ARCHITECTURE)
        .map(|violation| BriefArchitecture {
            rule: violation.rule,
            severity: violation.severity.as_str().to_string(),
            source: violation.source_file,
            target: violation.target_file,
            description: violation.description,
        })
        .collect();

    let mut next_queries = Vec::new();
    if let Some(top) = relevant_files.first() {
        next_queries.push(format!("trics atlas impact --file {}", top.path));
        next_queries.push(format!("trics atlas graph --file {} --depth 2", top.path));
    }
    if !input.architecture_rules.is_empty() {
        next_queries.push("trics atlas architecture".to_string());
    }
    next_queries.push("trics guard scan . --offline".to_string());

    let top_paths: Vec<&str> = relevant_files
        .iter()
        .take(2)
        .map(|file| file.path.as_str())
        .collect();
    let relevant_phrase = if top_paths.is_empty() {
        "no indexed file matched the task".to_string()
    } else {
        format!("top relevant file(s): {}", top_paths.join(", "))
    };
    let impact_total = impact_summary.changed_files.len()
        + impact_summary.direct_dependents.len()
        + impact_summary.transitive_dependents.len();
    let impact_phrase = if impact_total == 0 {
        None
    } else if projected {
        Some(format!(
            "projected impact (intent-based, not Git-discovered) covers {} seed, {} direct and {} transitive file(s)",
            impact_summary.changed_files.len(),
            impact_summary.direct_dependents.len(),
            impact_summary.transitive_dependents.len()
        ))
    } else {
        Some(format!(
            "impact covers {} changed, {} direct and {} transitive file(s)",
            impact_summary.changed_files.len(),
            impact_summary.direct_dependents.len(),
            impact_summary.transitive_dependents.len()
        ))
    };
    let mut summary_parts = vec![
        format!("Indexed {file_count} files, {symbol_count} symbols and {edge_count} edges"),
        relevant_phrase,
    ];
    if let Some(phrase) = impact_phrase {
        summary_parts.push(phrase);
    }
    summary_parts.push(format!("{high_critical} high/critical open finding(s)"));
    if let Some(reason) = &stale_reason {
        summary_parts.push(format!("index may be stale ({reason})"));
    }
    let summary = format!("{}.", summary_parts.join("; "));

    let brief = Brief {
        schema: SCHEMA.to_string(),
        task,
        project,
        index,
        summary,
        relevant_files,
        impact,
        hotspots,
        findings,
        architecture,
        next_queries,
        warnings,
        truncated,
        estimated_tokens: 0,
    };
    finalize(brief, budget)
}

/// Split a task/name/path into lowercase tokens, splitting camelCase and
/// dropping short tokens, duplicates and common stop words.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut spaced = String::with_capacity(text.len() + 8);
    let mut previous_lower_or_digit = false;
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            if ch.is_uppercase() && previous_lower_or_digit {
                spaced.push(' ');
            }
            spaced.push(ch);
            previous_lower_or_digit = ch.is_lowercase() || ch.is_ascii_digit();
        } else {
            spaced.push(' ');
            previous_lower_or_digit = false;
        }
    }
    let mut tokens = Vec::new();
    for word in spaced.split_whitespace() {
        let lower = word.to_lowercase();
        if lower.chars().count() < 2 || STOP_WORDS.contains(&lower.as_str()) {
            continue;
        }
        if !tokens.contains(&lower) {
            tokens.push(lower);
        }
    }
    tokens
}

fn count_matches(text: &str, tokens: &[String]) -> usize {
    let lower = text.to_lowercase();
    tokens
        .iter()
        .filter(|token| lower.contains(token.as_str()))
        .count()
}

fn round_two(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|item| item == value) {
        list.push(value.to_string());
    }
}

fn push_unique_symbol(list: &mut Vec<SymbolRef>, value: SymbolRef) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn cap_list(items: &[String], max: usize) -> (Vec<String>, bool) {
    if items.len() > max {
        (items.iter().take(max).cloned().collect(), true)
    } else {
        (items.to_vec(), false)
    }
}

/// Enforce the approximate token budget by trimming in a fixed order:
/// architecture, findings, hotspots, relevant files, symbols, then lower-priority
/// fallback fields. `estimated_tokens` is converged to the serialized size.
pub fn finalize(mut brief: Brief, budget: usize) -> Brief {
    let budget = if budget == 0 { DEFAULT_BUDGET } else { budget };
    loop {
        settle_estimated_tokens(&mut brief);
        if brief.estimated_tokens <= budget {
            break;
        }
        if trim_one(&mut brief) {
            brief.truncated = true;
        } else {
            settle_estimated_tokens(&mut brief);
            break;
        }
    }
    brief
}

fn settle_estimated_tokens(brief: &mut Brief) {
    for _ in 0..16 {
        let estimate = estimate_tokens(brief);
        if brief.estimated_tokens == estimate {
            return;
        }
        brief.estimated_tokens = estimate;
    }
}

pub fn estimate_tokens(brief: &Brief) -> usize {
    let chars = serde_json::to_string_pretty(brief)
        .map(|text| text.chars().count())
        .unwrap_or(0);
    chars.div_ceil(4)
}

fn trim_one(brief: &mut Brief) -> bool {
    if brief.architecture.pop().is_some() {
        return true;
    }
    if brief.findings.pop().is_some() {
        return true;
    }
    if brief.hotspots.pop().is_some() {
        return true;
    }
    if brief.relevant_files.len() > 1 {
        brief.relevant_files.pop();
        return true;
    }
    for file in brief.relevant_files.iter_mut().rev() {
        if file.symbols.pop().is_some() {
            return true;
        }
    }
    if brief.relevant_files.pop().is_some() {
        return true;
    }
    if brief.impact.transitive.pop().is_some() {
        return true;
    }
    if brief.impact.direct.pop().is_some() {
        return true;
    }
    if brief.impact.tests.pop().is_some() {
        return true;
    }
    if brief.impact.services.pop().is_some() {
        return true;
    }
    if brief.impact.changed.pop().is_some() {
        return true;
    }
    if brief.next_queries.pop().is_some() {
        return true;
    }
    if shrink_string(&mut brief.summary) {
        return true;
    }
    if shrink_string(&mut brief.task) {
        return true;
    }
    false
}

fn shrink_string(value: &mut String) -> bool {
    let count = value.chars().count();
    if count <= 12 {
        return false;
    }
    let keep = (count * 2 / 3).max(12);
    let mut truncated: String = value.chars().take(keep).collect();
    truncated.push('…');
    *value = truncated;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{
        Confidence, EdgeKind, Engine, RelationConfidence, SymbolKind, Visibility,
    };

    fn symbol(path: &str, name: &str, line: u32) -> Symbol {
        Symbol {
            id: format!("{path}:{name}:{line}"),
            project_id: "p".into(),
            file_path: path.into(),
            name: name.into(),
            kind: SymbolKind::Function,
            visibility: Visibility::Public,
            signature: format!("pub fn {name}()"),
            start_line: line,
            start_column: 0,
            end_line: line,
            parent: None,
            is_test: false,
            exported: true,
        }
    }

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

    fn base_input(task: &str) -> BriefInput {
        BriefInput {
            project_id: "p".into(),
            task: task.into(),
            project_name: "demo".into(),
            project_root: "/demo".into(),
            last_indexed_at: Some("2026-01-01T00:00:00Z".into()),
            budget: DEFAULT_BUDGET,
            max_files: DEFAULT_FILES,
            file_paths: vec![
                "src/agent/context.rs".into(),
                "src/agent/router.rs".into(),
                "src/billing/invoice.rs".into(),
            ],
            symbols: vec![
                symbol("src/agent/context.rs", "build_context_brief", 10),
                symbol("src/agent/router.rs", "route_agent", 4),
                symbol("src/billing/invoice.rs", "issue_invoice", 8),
            ],
            edges: vec![
                edge("src/agent/router.rs", "src/agent/context.rs"),
                edge("src/agent/context.rs", "src/billing/invoice.rs"),
            ],
            search_hits: Vec::new(),
            changed_files: Vec::new(),
            services: Vec::new(),
            findings: Vec::new(),
            architecture_rules: Vec::new(),
        }
    }

    #[test]
    fn tokenize_splits_camel_case_and_filters_stop_words() {
        let tokens = tokenize("Add processPayment support for the agent-context");
        assert_eq!(
            tokens,
            vec!["process", "payment", "support", "agent", "context"]
        );
        let deduped = tokenize("context context CONTEXT");
        assert_eq!(deduped, vec!["context"]);
    }

    #[test]
    fn ranking_uses_search_hits_path_tokens_and_graph_centrality() {
        let mut input = base_input("agent context integration");
        input.search_hits = vec![SearchHit {
            kind: "function".into(),
            name: "build_context_brief".into(),
            path: "src/agent/context.rs".into(),
            line: 10,
            detail: "pub fn build_context_brief() (score 4.0)".into(),
        }];
        let brief = build_brief(input);
        assert_eq!(brief.relevant_files[0].path, "src/agent/context.rs");
        let top = &brief.relevant_files[0];
        assert!(top.score > 0.0);
        assert_eq!(top.symbols.len(), 1);
        assert_eq!(top.symbols[0].name, "build_context_brief");
        assert_eq!(top.symbols[0].kind, "function");
        assert_eq!(top.symbols[0].line, 10);
        assert!(top.why.iter().any(|why| why == "symbol name match"));
        assert!(top
            .why
            .iter()
            .any(|why| why.starts_with("dependency graph node")));
        let agent_paths: Vec<&str> = brief
            .relevant_files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert!(agent_paths.contains(&"src/agent/router.rs"));
        assert!(agent_paths.contains(&"src/agent/context.rs"));
        assert!(!agent_paths.contains(&"src/billing/invoice.rs"));
        assert_eq!(brief.relevant_files.len(), 2);
    }

    #[test]
    fn augmented_path_matching_is_deduplicated_and_deterministic() {
        let input = base_input("agent context integration");
        let first = build_brief(input);
        let second = build_brief(base_input("agent context integration"));
        assert_eq!(first, second);
        let paths: Vec<&str> = first
            .relevant_files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(paths, vec!["src/agent/context.rs", "src/agent/router.rs"]);
        assert!(first
            .relevant_files
            .iter()
            .all(|file| file.why.iter().any(|why| why == "path token match")));
    }

    #[test]
    fn empty_index_returns_valid_envelope() {
        let mut input = base_input("agent context integration");
        input.file_paths.clear();
        input.symbols.clear();
        input.edges.clear();
        input.last_indexed_at = None;
        let brief = build_brief(input);
        let value = serde_json::to_value(&brief).unwrap();
        let object = value.as_object().unwrap();
        let expected = [
            "schema",
            "task",
            "project",
            "index",
            "summary",
            "relevant_files",
            "impact",
            "hotspots",
            "findings",
            "architecture",
            "next_queries",
            "warnings",
            "truncated",
            "estimated_tokens",
        ];
        assert_eq!(object.len(), expected.len());
        for key in expected {
            assert!(object.contains_key(key), "missing key {key}");
        }
        assert_eq!(brief.schema, SCHEMA);
        assert!(!brief.index.indexed);
        assert_eq!(brief.index.files, 0);
        assert!(brief.relevant_files.is_empty());
        assert!(brief.impact.changed.is_empty());
        assert!(brief.impact.direct.is_empty());
        assert!(brief.impact.transitive.is_empty());
        assert!(brief.impact.tests.is_empty());
        assert!(brief.impact.services.is_empty());
        assert!(brief.summary.contains("trics atlas index ."));
        assert!(brief
            .warnings
            .iter()
            .any(|warning| warning.contains("trics atlas index .")));
        assert!(brief.estimated_tokens <= DEFAULT_BUDGET);
        assert_eq!(value["index"]["lastIndexedAt"], serde_json::Value::Null);
    }

    #[test]
    fn projected_impact_is_warned_and_distinguished_from_git_changes() {
        let mut input = base_input("agent context integration");
        input.findings = vec![Finding::new(
            "p",
            Engine::Guard,
            "SEC001",
            "Hardcoded secret",
            Severity::High,
            Confidence::High,
        )
        .with_location("src/agent/context.rs", 3)];
        let projected = build_brief(input);
        assert!(projected
            .warnings
            .iter()
            .any(|warning| warning.contains("not Git-discovered")));
        assert!(projected.summary.contains("projected impact"));
        assert_eq!(
            projected.impact.changed,
            vec!["src/agent/context.rs", "src/agent/router.rs"]
        );
        let seed = projected
            .relevant_files
            .iter()
            .find(|file| file.path == "src/agent/context.rs")
            .unwrap();
        assert!(seed.why.iter().any(|why| why == "impact seed (projected)"));
        let dependent = projected
            .relevant_files
            .iter()
            .find(|file| file.path == "src/agent/router.rs")
            .unwrap();
        assert!(dependent
            .why
            .iter()
            .any(|why| why == "direct dependent of projected seed"));
        assert_eq!(projected.findings.len(), 1);
        assert_eq!(projected.findings[0].severity, "high");

        let mut changed_input = base_input("agent context integration");
        changed_input.changed_files = vec!["src/agent/context.rs".into()];
        let changed = build_brief(changed_input);
        assert!(!changed
            .warnings
            .iter()
            .any(|warning| warning.contains("not Git-discovered")));
        assert!(!changed.summary.contains("projected impact"));
        assert_eq!(changed.impact.changed, vec!["src/agent/context.rs"]);
        assert!(changed
            .impact
            .direct
            .contains(&"src/agent/router.rs".into()));
        assert!(changed
            .warnings
            .iter()
            .any(|warning| warning.contains("may be stale")));
        let seed = changed
            .relevant_files
            .iter()
            .find(|file| file.path == "src/agent/context.rs")
            .unwrap();
        assert!(seed.why.iter().any(|why| why == "changed file (Git)"));
    }

    #[test]
    fn budget_trims_in_order_and_reports_estimated_tokens() {
        let mut input = base_input("agent context integration");
        input.max_files = 3;
        for index in 0..12 {
            input.findings.push(
                Finding::new(
                    "p",
                    Engine::Guard,
                    format!("RULE{index:02}"),
                    format!("Finding number {index} with a reasonably descriptive message"),
                    if index < 4 {
                        Severity::Critical
                    } else {
                        Severity::Medium
                    },
                    Confidence::Medium,
                )
                .with_location("src/agent/context.rs", index + 1),
            );
        }
        input.architecture_rules = (0..8)
            .map(|index| ArchitectureRule {
                name: format!("Rule {index}"),
                description: "agent must not depend on billing".into(),
                source: "src/agent/**".into(),
                forbidden: vec!["src/billing/**".into()],
                severity: Severity::High,
                reason: None,
            })
            .collect();
        let brief = build_brief(input.clone());
        assert_eq!(brief.architecture.len(), MAX_ARCHITECTURE);
        assert_eq!(brief.findings.len(), MAX_FINDINGS);
        assert!(brief.findings[0].severity == "critical");
        assert!(brief.hotspots.len() <= MAX_HOTSPOTS);
        assert!(!brief.truncated);

        let mut small_input = input;
        small_input.budget = 420;
        let trimmed = build_brief(small_input);
        assert!(trimmed.truncated);
        assert!(
            trimmed.estimated_tokens <= 420,
            "{}",
            trimmed.estimated_tokens
        );
        let serialized = serde_json::to_string_pretty(&trimmed).unwrap();
        assert_eq!(
            trimmed.estimated_tokens,
            serialized.chars().count().div_ceil(4)
        );
        assert!(trimmed.architecture.len() < MAX_ARCHITECTURE);
        assert!(trimmed.findings.len() <= MAX_FINDINGS);

        // Directly verify the declared trim order on a synthetic brief.
        let mut synthetic = build_brief(base_input("agent context integration"));
        synthetic.architecture = vec![BriefArchitecture {
            rule: "r".into(),
            severity: "high".into(),
            source: "a".into(),
            target: "b".into(),
            description: "d".into(),
        }];
        synthetic.findings = vec![BriefFinding {
            severity: "high".into(),
            rule: "r".into(),
            file: "a".into(),
            line: 1,
            message: "m".into(),
            confidence: "high".into(),
        }];
        synthetic.hotspots = vec![BriefHotspot {
            path: "a".into(),
            score: 1.0,
            reason: "r".into(),
        }];
        assert!(trim_one(&mut synthetic));
        assert!(synthetic.architecture.is_empty());
        assert!(!synthetic.findings.is_empty());
        assert!(trim_one(&mut synthetic));
        assert!(synthetic.findings.is_empty());
        assert!(!synthetic.hotspots.is_empty());
        assert!(trim_one(&mut synthetic));
        assert!(synthetic.hotspots.is_empty());
        assert!(!synthetic.relevant_files.is_empty());
    }
}
