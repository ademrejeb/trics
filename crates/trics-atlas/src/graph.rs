//! File-level dependency graph construction with confidence-labelled edges.

use std::collections::{BTreeSet, HashMap, HashSet};

use trics_core::models::{EdgeKind, FileAnalysis, GraphEdge, Language, RelationConfidence, Symbol};

#[derive(Debug, Clone, Default)]
pub struct GraphBuildStats {
    pub import_edges: usize,
    pub call_edges: usize,
    pub inheritance_edges: usize,
    pub test_edges: usize,
    pub unresolved_imports: usize,
    pub ambiguous_calls: usize,
}

pub struct CodeGraph {
    pub project_id: String,
    pub edges: Vec<GraphEdge>,
    pub forward: HashMap<String, Vec<usize>>,
    pub reverse: HashMap<String, Vec<usize>>,
}

impl CodeGraph {
    pub fn new(project_id: &str, edges: &[GraphEdge]) -> Self {
        let mut forward: HashMap<String, Vec<usize>> = HashMap::new();
        let mut reverse: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, edge) in edges.iter().enumerate() {
            forward
                .entry(edge.from_path.clone())
                .or_default()
                .push(index);
            reverse.entry(edge.to_path.clone()).or_default().push(index);
        }
        Self {
            project_id: project_id.to_string(),
            edges: edges.to_vec(),
            forward,
            reverse,
        }
    }

    pub fn from_store(
        store: &dyn trics_core::Store,
        project_id: &str,
    ) -> trics_core::TricsResult<Self> {
        let edges = store.list_edges(project_id)?;
        Ok(Self::new(project_id, &edges))
    }

    pub fn dependencies(&self, file: &str) -> Vec<&GraphEdge> {
        self.forward
            .get(file)
            .map(|indices| {
                indices
                    .iter()
                    .filter_map(|index| self.edges.get(*index))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn dependents(&self, file: &str) -> Vec<&GraphEdge> {
        self.reverse
            .get(file)
            .map(|indices| {
                indices
                    .iter()
                    .filter_map(|index| self.edges.get(*index))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Reverse breadth-first traversal, excluding test edges by default.
    pub fn reverse_bfs(
        &self,
        roots: &[String],
        max_nodes: usize,
        include_tests: bool,
    ) -> (Vec<String>, HashMap<String, String>, Vec<String>) {
        let mut seen: HashSet<String> = roots.iter().cloned().collect();
        let mut order = Vec::new();
        let mut parent: HashMap<String, String> = HashMap::new();
        let mut inferred = BTreeSet::new();
        let mut queue: Vec<String> = roots.to_vec();
        while let Some(current) = queue.pop() {
            if order.len() >= max_nodes {
                break;
            }
            for edge in self.dependents(&current) {
                if !include_tests && edge.kind == EdgeKind::Test {
                    continue;
                }
                if seen.insert(edge.from_path.clone()) {
                    parent.insert(edge.from_path.clone(), current.clone());
                    if edge.confidence != RelationConfidence::Resolved {
                        inferred.insert(edge.from_path.clone());
                    }
                    order.push(edge.from_path.clone());
                    queue.push(edge.from_path.clone());
                }
            }
        }
        (order, parent, inferred.into_iter().collect())
    }

    pub fn path_to_root(&self, parent: &HashMap<String, String>, node: &str) -> Vec<String> {
        let mut path = vec![node.to_string()];
        let mut cursor = node.to_string();
        let mut guard = 0;
        while let Some(next) = parent.get(&cursor) {
            path.push(next.clone());
            cursor = next.clone();
            guard += 1;
            if guard > 512 {
                break;
            }
        }
        path.reverse();
        path
    }
}

pub fn build_edges(
    project_id: &str,
    analyses: &[FileAnalysis],
    symbols: &[Symbol],
) -> (Vec<GraphEdge>, GraphBuildStats) {
    let mut stats = GraphBuildStats::default();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut seen: HashSet<(String, String, EdgeKind, Option<String>)> = HashSet::new();

    let files: HashSet<String> = analyses
        .iter()
        .map(|analysis| analysis.path.clone())
        .collect();

    // Imports first: they are evidence for call resolution.
    for analysis in analyses {
        for import in &analysis.imports {
            let targets = resolve_import(&analysis.path, analysis.language, &import.spec, &files);
            if targets.is_empty() {
                stats.unresolved_imports += 1;
                continue;
            }
            let kind = if matches!(analysis.language, Language::C | Language::Cpp) {
                EdgeKind::Include
            } else {
                EdgeKind::Import
            };
            for (target, confidence) in targets {
                if target == analysis.path {
                    continue;
                }
                add_edge(
                    &mut edges,
                    &mut seen,
                    &mut stats,
                    GraphEdge {
                        project_id: project_id.to_string(),
                        from_path: analysis.path.clone(),
                        to_path: target,
                        kind,
                        confidence,
                        symbol: None,
                        evidence: Some(import.spec.clone()),
                    },
                );
            }
        }
    }

    // Symbol indexes.
    let mut by_name: HashMap<String, Vec<&Symbol>> = HashMap::new();
    for symbol in symbols {
        by_name
            .entry(symbol.name.to_ascii_lowercase())
            .or_default()
            .push(symbol);
    }
    let mut by_file: HashMap<&str, Vec<&Symbol>> = HashMap::new();
    for symbol in symbols {
        by_file.entry(&symbol.file_path).or_default().push(symbol);
    }

    let mut import_targets: HashMap<String, HashSet<String>> = HashMap::new();
    for edge in &edges {
        if edge.kind == EdgeKind::Import || edge.kind == EdgeKind::Include {
            import_targets
                .entry(edge.from_path.clone())
                .or_default()
                .insert(edge.to_path.clone());
        }
    }
    let imports_by_file =
        |file: &str| -> HashSet<String> { import_targets.get(file).cloned().unwrap_or_default() };

    // Calls.
    for analysis in analyses {
        let imports = imports_by_file(&analysis.path);
        let local_symbols = by_file
            .get(analysis.path.as_str())
            .cloned()
            .unwrap_or_default();
        for call in &analysis.calls {
            let caller_symbol = match &call.caller {
                Some(caller) => local_symbols
                    .iter()
                    .find(|symbol| symbol.qualified_name() == *caller || symbol.name == *caller),
                None => None,
            };
            let Some(targets) = by_name.get(&call.callee.to_ascii_lowercase()) else {
                continue;
            };
            let local: Vec<&&Symbol> = targets
                .iter()
                .filter(|symbol| symbol.file_path == analysis.path)
                .collect();
            let candidate = if local.len() == 1 {
                Some((*local[0], RelationConfidence::Resolved))
            } else if local.len() > 1 {
                None
            } else {
                let imported: Vec<&&Symbol> = targets
                    .iter()
                    .filter(|symbol| imports.contains(&symbol.file_path))
                    .collect();
                match imported.len() {
                    1 => Some((*imported[0], RelationConfidence::Resolved)),
                    0 if targets.len() == 1 => Some((targets[0], RelationConfidence::Probable)),
                    _ => {
                        stats.ambiguous_calls += 1;
                        None
                    }
                }
            };
            let Some((target, confidence)) = candidate else {
                continue;
            };
            if let Some(caller) = caller_symbol {
                if caller.id == target.id {
                    // Recursion is a real edge and is useful for impact analysis.
                }
            }
            add_edge(
                &mut edges,
                &mut seen,
                &mut stats,
                GraphEdge {
                    project_id: project_id.to_string(),
                    from_path: analysis.path.clone(),
                    to_path: target.file_path.clone(),
                    kind: EdgeKind::Call,
                    confidence,
                    symbol: Some(target.qualified_name()),
                    evidence: call.caller.clone(),
                },
            );
        }
    }

    // Inheritance / implementation (best effort by unique symbol name).
    for analysis in analyses {
        let imports = imports_by_file(&analysis.path);
        for base in &analysis.inheritance {
            let short = base.rsplit(['.', ':']).next().unwrap_or(base);
            let Some(targets) = by_name.get(&short.to_ascii_lowercase()) else {
                continue;
            };
            let classes: Vec<&&Symbol> = targets
                .iter()
                .filter(|symbol| {
                    matches!(
                        symbol.kind,
                        trics_core::models::SymbolKind::Class
                            | trics_core::models::SymbolKind::Interface
                            | trics_core::models::SymbolKind::Trait
                            | trics_core::models::SymbolKind::Struct
                    )
                })
                .collect();
            if classes.len() != 1 {
                continue;
            }
            let target = classes[0];
            let confidence =
                if imports.contains(&target.file_path) || target.file_path == analysis.path {
                    RelationConfidence::Resolved
                } else {
                    RelationConfidence::Probable
                };
            add_edge(
                &mut edges,
                &mut seen,
                &mut stats,
                GraphEdge {
                    project_id: project_id.to_string(),
                    from_path: analysis.path.clone(),
                    to_path: target.file_path.clone(),
                    kind: EdgeKind::Inherit,
                    confidence,
                    symbol: Some(target.qualified_name()),
                    evidence: Some(base.clone()),
                },
            );
        }
    }

    // Test relationships: a test file that depends on a file marks that target.
    let test_files: HashSet<String> = symbols
        .iter()
        .filter(|symbol| symbol.is_test)
        .map(|symbol| symbol.file_path.clone())
        .collect();
    let current_edges = edges.clone();
    for edge in &current_edges {
        if test_files.contains(&edge.from_path)
            && edge.to_path != edge.from_path
            && matches!(
                edge.kind,
                EdgeKind::Import | EdgeKind::Call | EdgeKind::Include
            )
        {
            add_edge(
                &mut edges,
                &mut seen,
                &mut stats,
                GraphEdge {
                    project_id: project_id.to_string(),
                    from_path: edge.from_path.clone(),
                    to_path: edge.to_path.clone(),
                    kind: EdgeKind::Test,
                    confidence: edge.confidence,
                    symbol: None,
                    evidence: Some("test dependency".to_string()),
                },
            );
        }
    }

    (edges, stats)
}

fn add_edge(
    edges: &mut Vec<GraphEdge>,
    seen: &mut HashSet<(String, String, EdgeKind, Option<String>)>,
    stats: &mut GraphBuildStats,
    edge: GraphEdge,
) {
    let key = (
        edge.from_path.clone(),
        edge.to_path.clone(),
        edge.kind,
        edge.symbol.clone(),
    );
    if seen.insert(key) {
        match edge.kind {
            EdgeKind::Import | EdgeKind::Include => stats.import_edges += 1,
            EdgeKind::Call => stats.call_edges += 1,
            EdgeKind::Inherit | EdgeKind::Implement => stats.inheritance_edges += 1,
            EdgeKind::Test => stats.test_edges += 1,
            _ => {}
        }
        edges.push(edge);
    }
}

fn normalize(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in replaced.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn is_external(spec: &str) -> bool {
    spec.starts_with("http://")
        || spec.starts_with("https://")
        || spec.starts_with("//")
        || spec.starts_with("data:")
        || spec.starts_with("mailto:")
        || spec.starts_with('#')
}

fn resolve_import(
    from_path: &str,
    language: Language,
    spec: &str,
    files: &HashSet<String>,
) -> Vec<(String, RelationConfidence)> {
    let spec = spec.trim();
    if spec.is_empty() || is_external(spec) {
        return Vec::new();
    }
    let from_dir = from_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");

    let candidates = candidate_paths(language, from_dir, spec);
    for candidate in &candidates {
        let normalized = normalize(candidate);
        if files.contains(&normalized) {
            return vec![(normalized, RelationConfidence::Resolved)];
        }
    }

    // Unique basename fallback (common for C/C++ includes and generated layouts).
    if matches!(
        language,
        Language::C | Language::Cpp | Language::Php | Language::Html | Language::Css
    ) {
        let base = spec.rsplit('/').next().unwrap_or(spec);
        let matches: Vec<&String> = files
            .iter()
            .filter(|path| path.rsplit('/').next() == Some(base))
            .collect();
        if matches.len() == 1 {
            return vec![(matches[0].clone(), RelationConfidence::Probable)];
        }
    }

    // Package-style ecosystems: match a path suffix, preferring the deepest.
    let dotted = spec.replace('.', "/");
    let suffix = dotted.trim_start_matches('/');
    if !suffix.is_empty() && !suffix.contains('*') {
        let mut matches: Vec<&String> = files
            .iter()
            .filter(|path| {
                path.trim_end_matches(|ch| ch != '.').starts_with(suffix)
                    || path.contains(&format!("/{suffix}/"))
                    || path.contains(&format!("/{suffix}."))
            })
            .collect();
        matches.sort_by_key(|path| path.len());
        if matches.len() == 1 {
            return vec![(matches[0].clone(), RelationConfidence::Probable)];
        }
        if matches.len() > 1 && matches!(language, Language::Go) {
            return matches
                .into_iter()
                .map(|path| (path.clone(), RelationConfidence::Probable))
                .collect();
        }
    }
    Vec::new()
}

fn candidate_paths(language: Language, from_dir: &str, spec: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let relative = spec.starts_with('.') || spec.starts_with('/') || spec.starts_with("../");
    match language {
        Language::JavaScript
        | Language::TypeScript
        | Language::Tsx
        | Language::Html
        | Language::Css => {
            let base = if let Some(stripped) = spec.strip_prefix("/") {
                stripped.to_string()
            } else {
                normalize(&format!("{from_dir}/{spec}"))
            };
            for extension in ["ts", "tsx", "js", "jsx", "mjs", "cjs", "vue", "css", "html"] {
                candidates.push(format!("{base}.{extension}"));
            }
            for extension in ["ts", "tsx", "js", "jsx"] {
                candidates.push(format!("{base}/index.{extension}"));
            }
            candidates.push(base);
        }
        Language::Python => {
            let dots = spec.chars().take_while(|ch| *ch == '.').count();
            let module = spec.trim_start_matches('.').replace('.', "/");
            let mut base = from_dir.to_string();
            for _ in 1..dots {
                base = base
                    .rsplit_once('/')
                    .map(|(parent, _)| parent.to_string())
                    .unwrap_or_default();
            }
            let joined = normalize(&format!("{base}/{module}"));
            candidates.push(format!("{joined}.py"));
            candidates.push(format!("{joined}/__init__.py"));
            candidates.push(format!("{module}.py"));
            candidates.push(format!("{module}/__init__.py"));
        }
        Language::Rust => {
            let cleaned = spec
                .trim_start_matches("crate::")
                .trim_start_matches("self::")
                .replace("super::", "../");
            let module = cleaned.replace("::", "/");
            let mut bases = vec![
                normalize(&format!("{from_dir}/{module}")),
                module.clone(),
                format!("src/{module}"),
            ];
            bases.dedup();
            for base in bases {
                candidates.push(format!("{base}.rs"));
                candidates.push(format!("{base}/mod.rs"));
            }
        }
        Language::Java => {
            let class = spec.rsplit('.').next().unwrap_or(spec);
            let path = spec.replace('.', "/");
            candidates.push(format!("{path}.java"));
            candidates.push(format!("{class}.java"));
        }
        Language::Go => {
            candidates.push(spec.to_string());
        }
        Language::CSharp => {
            let class = spec.rsplit('.').next().unwrap_or(spec);
            candidates.push(format!("{class}.cs"));
            candidates.push(format!("{}.cs", class.replace('.', "/")));
        }
        Language::Php => {
            let path = spec.replace('\\', "/");
            candidates.push(path.clone());
            candidates.push(format!("{from_dir}/{path}"));
        }
        Language::C | Language::Cpp => {
            candidates.push(normalize(&format!("{from_dir}/{spec}")));
            candidates.push(spec.to_string());
        }
        Language::Other => {}
    }
    let _ = relative;
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{CallRef, ImportRef, SymbolKind};

    fn analysis(path: &str, language: Language, imports: Vec<&str>) -> FileAnalysis {
        FileAnalysis {
            project_id: "p".into(),
            path: path.into(),
            language,
            imports: imports
                .into_iter()
                .map(|spec| ImportRef {
                    spec: spec.into(),
                    line: 1,
                })
                .collect(),
            calls: Vec::new(),
            inheritance: Vec::new(),
            exports: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn symbol(path: &str, name: &str, kind: SymbolKind) -> Symbol {
        Symbol {
            id: format!("{path}:{name}"),
            project_id: "p".into(),
            file_path: path.into(),
            name: name.into(),
            kind,
            visibility: trics_core::models::Visibility::Public,
            signature: format!("fn {name}()"),
            start_line: 1,
            start_column: 0,
            end_line: 2,
            parent: None,
            is_test: false,
            exported: true,
        }
    }

    #[test]
    fn resolves_relative_typescript_imports() {
        let files: HashSet<String> = ["src/auth/service.ts", "src/auth/controller.ts"]
            .iter()
            .map(|path| path.to_string())
            .collect();
        let resolved = resolve_import(
            "src/auth/controller.ts",
            Language::TypeScript,
            "./service",
            &files,
        );
        assert_eq!(resolved[0].0, "src/auth/service.ts");
        assert_eq!(resolved[0].1, RelationConfidence::Resolved);
    }

    #[test]
    fn resolves_rust_modules() {
        let files: HashSet<String> = ["src/auth/service.rs", "src/main.rs"]
            .iter()
            .map(|path| path.to_string())
            .collect();
        let resolved = resolve_import(
            "src/main.rs",
            Language::Rust,
            "crate::auth::service",
            &files,
        );
        assert_eq!(resolved[0].0, "src/auth/service.rs");
    }

    #[test]
    fn unique_local_calls_are_resolved_and_ambiguous_calls_are_not() {
        let analyses = [
            analysis("src/a.rs", Language::Rust, vec![]),
            analysis("src/b.rs", Language::Rust, vec![]),
        ];
        let mut a = analyses[0].clone();
        a.calls.push(CallRef {
            caller: Some("run".into()),
            callee: "helper".into(),
            line: 4,
        });
        let mut symbols = vec![
            symbol("src/a.rs", "run", SymbolKind::Function),
            symbol("src/a.rs", "helper", SymbolKind::Function),
            symbol("src/b.rs", "helper", SymbolKind::Function),
        ];
        symbols[0].parent = None;
        let (edges, _) = build_edges("p", &[a, analyses[1].clone()], &symbols);
        let calls: Vec<&GraphEdge> = edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::Call)
            .collect();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].to_path, "src/a.rs");
        assert_eq!(calls[0].confidence, RelationConfidence::Resolved);
    }

    #[test]
    fn test_files_get_test_edges() {
        let analyses = vec![
            analysis("src/auth.rs", Language::Rust, vec![]),
            analysis("tests/auth_test.rs", Language::Rust, vec!["crate::auth"]),
        ];
        let mut test_symbol = symbol("tests/auth_test.rs", "test_login", SymbolKind::Test);
        test_symbol.is_test = true;
        let symbols = vec![
            symbol("src/auth.rs", "login", SymbolKind::Function),
            test_symbol,
        ];
        let (edges, _) = build_edges("p", &analyses, &symbols);
        assert!(edges
            .iter()
            .any(|edge| edge.kind == EdgeKind::Test && edge.to_path == "src/auth.rs"));
    }
}
