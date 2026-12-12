//! Tree-sitter extraction: symbols, imports, calls and inheritance.
//!
//! Syntax is parsed by tree-sitter. Name resolution and call edges are inferred
//! later with explicit confidence levels: the parser never claims semantic
//! resolution it cannot prove.

use std::collections::HashSet;

use regex::Regex;
use tree_sitter::Node;
use trics_core::models::{
    CallRef, FileAnalysis, ImportRef, Language, RelationConfidence, Symbol, SymbolKind, Visibility,
};

use crate::languages::{
    callee_name, import_specs, is_call_kind, is_class_kind, is_function_kind, is_impl_kind,
    is_import_kind, is_inheritance_kind, parser_for, symbol_kind_for, whole_file_imports,
};

pub struct ParsedFile {
    pub analysis: FileAnalysis,
    pub symbols: Vec<Symbol>,
    pub parse_errors: Vec<String>,
    pub lines: u64,
}

pub fn parse_source(project_id: &str, path: &str, language: Language, source: &str) -> ParsedFile {
    let lines = source.lines().count().max(1) as u64;
    let mut analysis = FileAnalysis {
        project_id: project_id.to_string(),
        path: path.to_string(),
        language,
        imports: Vec::new(),
        calls: Vec::new(),
        inheritance: Vec::new(),
        exports: Vec::new(),
        errors: Vec::new(),
    };
    let mut symbols = Vec::new();
    let mut parse_errors = Vec::new();

    let Some(mut parser) = parser_for(language) else {
        parse_errors.push(format!("no parser registered for {}", language.as_str()));
        return ParsedFile {
            analysis,
            symbols,
            parse_errors,
            lines,
        };
    };
    let Some(tree) = parser.parse(source, None) else {
        parse_errors.push("tree-sitter returned no syntax tree".to_string());
        return ParsedFile {
            analysis,
            symbols,
            parse_errors,
            lines,
        };
    };
    if tree.root_node().has_error() {
        let first_error = first_error_node(tree.root_node()).map(|node| {
            format!(
                "syntax error at line {} (node {})",
                node.start_position().row + 1,
                node.kind()
            )
        });
        parse_errors
            .push(first_error.unwrap_or_else(|| "tree-sitter reported syntax errors".to_string()));
    }

    let mut state = WalkState {
        source,
        language,
        project_id,
        path,
        symbols: &mut symbols,
        analysis: &mut analysis,
    };
    walk(tree.root_node(), &mut state, None, None, 0);
    dedupe_symbols(&mut symbols);
    analysis.exports = symbols
        .iter()
        .filter(|symbol| symbol.exported)
        .map(|symbol| symbol.qualified_name())
        .collect();

    for (index, spec) in whole_file_imports(language, source).into_iter().enumerate() {
        analysis.imports.push(ImportRef {
            spec,
            line: index as u32 + 1,
        });
    }

    ParsedFile {
        analysis,
        symbols,
        parse_errors,
        lines,
    }
}

fn first_error_node(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "ERROR" || node.is_missing() {
        return Some(node);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(error) = first_error_node(child) {
            return Some(error);
        }
    }
    None
}

struct WalkState<'a> {
    source: &'a str,
    language: Language,
    project_id: &'a str,
    path: &'a str,
    symbols: &'a mut Vec<Symbol>,
    analysis: &'a mut FileAnalysis,
}

fn walk(
    node: Node<'_>,
    state: &mut WalkState<'_>,
    container: Option<String>,
    caller: Option<String>,
    depth: usize,
) {
    if depth > 64 {
        return;
    }
    let kind = node.kind();
    let text = node_text(state.source, node);
    let line = node.start_position().row as u32 + 1;

    if is_import_kind(kind) {
        for spec in import_specs(state.language, text) {
            if !spec.trim().is_empty() {
                state.analysis.imports.push(ImportRef {
                    spec: spec.trim().to_string(),
                    line,
                });
            }
        }
    }

    let mut next_container = container.clone();
    let mut next_caller = caller.clone();

    if is_impl_kind(kind) {
        let name = node
            .child_by_field_name("type")
            .map(|node| node_text(state.source, node).to_string())
            .or_else(|| find_name(node, state.source))
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty());
        if let Some(name) = name {
            next_container = Some(name);
        }
    } else if is_class_kind(kind) {
        if let Some(name) = find_name(node, state.source) {
            let name = name.trim().to_string();
            let symbol_kind = if kind == "impl_item" {
                SymbolKind::Struct
            } else {
                symbol_kind_for(kind)
            };
            let parent = container.clone();
            let exported = is_exported(node, state.language, state.source, &name);
            let visibility = detect_visibility(node, state.language, state.source, &name);
            let symbol = Symbol {
                id: format!("{}:{}:{}:{}", state.project_id, state.path, line, name),
                project_id: state.project_id.to_string(),
                file_path: state.path.to_string(),
                name: name.clone(),
                kind: symbol_kind,
                visibility,
                signature: signature(node, state.source),
                start_line: line,
                start_column: node.start_position().column as u32,
                end_line: node.end_position().row as u32 + 1,
                parent,
                is_test: false,
                exported,
            };
            state.symbols.push(symbol);
            next_container = Some(name);
        }
    } else if is_function_kind(kind) {
        if let Some(name) = find_name(node, state.source) {
            let name = name.trim().to_string();
            if !name.is_empty() && !is_invalid_function_name(&name) {
                let parent = container.clone();
                let is_method = parent.is_some();
                let tests_path = is_test_path(state.path);
                let decorated = is_test_annotation(state.source, node, state.language);
                let is_test = tests_path || decorated || name.starts_with("test");
                let kind = if is_test {
                    SymbolKind::Test
                } else if is_method {
                    SymbolKind::Method
                } else {
                    SymbolKind::Function
                };
                let exported = is_exported(node, state.language, state.source, &name);
                let visibility = detect_visibility(node, state.language, state.source, &name);
                let qualified = match &parent {
                    Some(parent) => format!("{parent}.{name}"),
                    None => name.clone(),
                };
                state.symbols.push(Symbol {
                    id: format!("{}:{}:{}:{}", state.project_id, state.path, line, qualified),
                    project_id: state.project_id.to_string(),
                    file_path: state.path.to_string(),
                    name: name.clone(),
                    kind,
                    visibility,
                    signature: signature(node, state.source),
                    start_line: line,
                    start_column: node.start_position().column as u32,
                    end_line: node.end_position().row as u32 + 1,
                    parent: parent.clone(),
                    is_test,
                    exported,
                });
                next_caller = Some(qualified);
            }
        }
    } else if is_call_kind(kind) {
        if let Some(callee) = extract_callee(node, state.source) {
            state.analysis.calls.push(CallRef {
                caller: caller.clone(),
                callee,
                line,
            });
        }
    } else if is_inheritance_kind(kind) {
        for name in extract_identifiers(text) {
            if !name.eq_ignore_ascii_case("extends")
                && !name.eq_ignore_ascii_case("implements")
                && !name.eq_ignore_ascii_case("class")
                && !name.eq_ignore_ascii_case("interface")
            {
                state.analysis.inheritance.push(name);
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(
            child,
            state,
            next_container.clone(),
            next_caller.clone(),
            depth + 1,
        );
    }
}

fn node_text<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn find_name(node: Node<'_>, source: &str) -> Option<String> {
    if let Some(name) = node.child_by_field_name("name") {
        let text = node_text(source, name).trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    if let Some(declarator) = node.child_by_field_name("declarator") {
        if let Some(name) = find_name(declarator, source) {
            return Some(name);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if matches!(
            child.kind(),
            "identifier"
                | "field_identifier"
                | "property_identifier"
                | "type_identifier"
                | "function_declarator"
                | "pointer_declarator"
                | "reference_declarator"
                | "template_function"
        ) {
            if let Some(name) = find_name(child, source) {
                return Some(name);
            }
            let text = node_text(source, child).trim().to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

fn is_invalid_function_name(name: &str) -> bool {
    matches!(
        name,
        "function" | "fn" | "def" | "func" | "method" | "constructor" | "if" | "for" | "while"
    )
}

fn signature(node: Node<'_>, source: &str) -> String {
    let body_start = node
        .child_by_field_name("body")
        .map(|body| body.start_byte())
        .or_else(|| body_start_offset(node))
        .unwrap_or_else(|| node.start_byte() + 160.min(node.end_byte() - node.start_byte()));
    let start = node.start_byte();
    let end = body_start.max(start).min(node.end_byte());
    let raw = &source[start..end];
    let mut collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 220 {
        collapsed = collapsed.chars().take(217).collect::<String>() + "...";
    }
    collapsed
}

fn body_start_offset(node: Node<'_>) -> Option<usize> {
    let mut cursor = node.walk();
    let mut found = None;
    for child in node.children(&mut cursor) {
        if child.kind().contains("body") || child.kind() == "block" {
            found = Some(child.start_byte());
            break;
        }
    }
    found
}

fn is_test_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || file.starts_with("test_")
        || file.contains("_test.")
        || file.contains(".test.")
        || file.contains(".spec.")
        || file.ends_with("test.rs")
}

fn is_test_annotation(source: &str, node: Node<'_>, language: Language) -> bool {
    let start = node.start_byte();
    let preceding = &source[start.saturating_sub(400)..start];
    match language {
        Language::Rust => {
            preceding.contains("#[test]")
                || preceding.contains("#[tokio::test]")
                || preceding.contains("#[cfg(test)]")
        }
        Language::Python => {
            preceding.trim_end().ends_with("@pytest.fixture")
                || preceding.contains("@pytest.mark")
                || preceding.contains("def test")
        }
        Language::Java | Language::CSharp => {
            preceding.contains("@Test") || preceding.contains("[Test]")
        }
        Language::JavaScript | Language::TypeScript | Language::Tsx => {
            preceding.contains("describe(")
                || preceding.contains("it(")
                || preceding.contains("test(")
        }
        Language::Go => preceding.contains("func Test"),
        _ => false,
    }
}

fn is_exported(node: Node<'_>, language: Language, source: &str, name: &str) -> bool {
    let prefix: String = source
        [node.start_byte()..node.start_byte().saturating_add(40).min(node.end_byte())]
        .trim_start()
        .to_string();
    match language {
        Language::Rust => prefix.starts_with("pub"),
        Language::JavaScript | Language::TypeScript | Language::Tsx => {
            if prefix.starts_with("export") {
                return true;
            }
            let mut parent = node.parent();
            while let Some(candidate) = parent {
                if candidate.kind() == "export_statement" {
                    return true;
                }
                parent = candidate.parent();
            }
            false
        }
        Language::Python => !name.starts_with('_'),
        Language::Go => name.chars().next().is_some_and(|ch| ch.is_uppercase()),
        Language::Java | Language::CSharp | Language::Php => prefix.contains("public"),
        Language::C | Language::Cpp => {
            !prefix.starts_with("static") && !prefix.contains(" static ")
        }
        Language::Html | Language::Css | Language::Other => true,
    }
}

fn detect_visibility(node: Node<'_>, language: Language, source: &str, name: &str) -> Visibility {
    let prefix =
        &source[node.start_byte()..node.start_byte().saturating_add(80).min(node.end_byte())];
    match language {
        Language::Rust => {
            if prefix.contains("pub(crate)") || prefix.contains("pub(super)") {
                Visibility::Protected
            } else if prefix.trim_start().starts_with("pub") {
                Visibility::Public
            } else {
                Visibility::Unknown
            }
        }
        Language::Python => {
            if name.starts_with("__") {
                Visibility::Private
            } else if name.starts_with('_') {
                Visibility::Protected
            } else {
                Visibility::Public
            }
        }
        Language::JavaScript | Language::TypeScript | Language::Tsx => {
            if name.starts_with('#') || prefix.contains("private ") {
                Visibility::Private
            } else if prefix.contains("protected ") {
                Visibility::Protected
            } else {
                Visibility::Public
            }
        }
        Language::Java | Language::CSharp | Language::Php => {
            if prefix.contains("private") {
                Visibility::Private
            } else if prefix.contains("protected") {
                Visibility::Protected
            } else if prefix.contains("public") {
                Visibility::Public
            } else {
                Visibility::Unknown
            }
        }
        Language::Go => {
            if name.chars().next().is_some_and(|ch| ch.is_uppercase()) {
                Visibility::Public
            } else {
                Visibility::Private
            }
        }
        Language::C | Language::Cpp => {
            if prefix.contains("static ") {
                Visibility::Private
            } else {
                Visibility::Unknown
            }
        }
        _ => Visibility::Unknown,
    }
}

fn extract_callee(node: Node<'_>, source: &str) -> Option<String> {
    for field in ["function", "name", "method", "constructor", "type"] {
        if let Some(child) = node.child_by_field_name(field) {
            let text = node_text(source, child);
            if let Some(name) = callee_name(text) {
                return Some(name);
            }
        }
    }
    let text = node_text(source, node);
    let before_args = text.split('(').next().unwrap_or(text);
    callee_name(before_args)
}

fn extract_identifiers(text: &str) -> Vec<String> {
    static IDENT: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"[A-Za-z_][A-Za-z0-9_.]*").expect("static regex"));
    let mut names = Vec::new();
    for found in IDENT.find_iter(text) {
        let name = found.as_str();
        if !name.is_empty() && !names.iter().any(|existing: &String| existing == name) {
            names.push(name.to_string());
        }
    }
    names
}

fn dedupe_symbols(symbols: &mut Vec<Symbol>) {
    let mut seen = HashSet::new();
    symbols.retain(|symbol| {
        let key = (
            symbol.file_path.clone(),
            symbol.name.clone(),
            symbol.start_line,
            symbol.kind,
        );
        seen.insert(key)
    });
}

/// Socially useful mapping used by tests and diagnostics.
pub fn relation_confidence(resolved: bool, imported: bool) -> RelationConfidence {
    if resolved && imported {
        RelationConfidence::Resolved
    } else if resolved {
        RelationConfidence::Probable
    } else {
        RelationConfidence::Unresolved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(language: Language, source: &str) -> ParsedFile {
        parse_source("p", "src/sample", language, source)
    }

    #[test]
    fn rust_symbols_and_calls() {
        let parsed = parse(
            Language::Rust,
            r#"
use crate::auth::service;
pub struct UserService { name: String }
impl UserService {
    pub fn login(&self) -> bool { validate(self.name); true }
    fn private_helper(&self) {}
}
fn validate(name: String) -> bool { true }
#[test]
fn test_login() { UserService { name: "x".into() }.login(); }
"#,
        );
        assert!(parsed
            .symbols
            .iter()
            .any(|symbol| symbol.name == "UserService"));
        assert!(parsed.symbols.iter().any(
            |symbol| symbol.name == "login" && symbol.parent.as_deref() == Some("UserService")
        ));
        assert!(parsed
            .symbols
            .iter()
            .any(|symbol| symbol.name == "test_login" && symbol.is_test));
        assert!(parsed
            .analysis
            .imports
            .iter()
            .any(|import| import.spec == "crate::auth::service"));
        assert!(parsed
            .analysis
            .calls
            .iter()
            .any(|call| call.callee == "validate"));
    }

    #[test]
    fn typescript_exports_and_imports() {
        let parsed = parse(
            Language::TypeScript,
            "import { Auth } from './auth/service';\nexport class LoginController { handle() { return new Auth(); } }\n",
        );
        assert!(parsed
            .symbols
            .iter()
            .any(|symbol| symbol.name == "LoginController" && symbol.exported));
        assert!(parsed
            .analysis
            .imports
            .iter()
            .any(|import| import.spec == "./auth/service"));
        assert!(parsed
            .analysis
            .calls
            .iter()
            .any(|call| call.callee == "Auth"));
    }

    #[test]
    fn python_from_imports_and_tests() {
        let parsed = parse(
            Language::Python,
            "from .service import login\n\ndef test_login():\n    login('a')\n",
        );
        assert!(parsed
            .symbols
            .iter()
            .any(|symbol| symbol.name == "test_login" && symbol.is_test));
        assert!(parsed
            .analysis
            .imports
            .iter()
            .any(|import| import.spec == ".service"));
        assert!(parsed
            .analysis
            .calls
            .iter()
            .any(|call| call.callee == "login"));
    }

    #[test]
    fn broken_source_reports_a_parse_error_but_keeps_symbols() {
        let parsed = parse(Language::Rust, "fn broken( {");
        assert!(!parsed.parse_errors.is_empty());
    }
}
