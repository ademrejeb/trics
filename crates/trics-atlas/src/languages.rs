//! Language detection and tree-sitter wiring for every first-class language.

use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Language as TsLanguage, Parser};
use trics_core::models::Language;

pub fn parser_for(language: Language) -> Option<Parser> {
    let ts = ts_language(language)?;
    let mut parser = Parser::new();
    parser.set_language(&ts).ok()?;
    Some(parser)
}

pub fn ts_language(language: Language) -> Option<TsLanguage> {
    Some(match language {
        Language::Rust => tree_sitter_rust::LANGUAGE.into(),
        Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::Java => tree_sitter_java::LANGUAGE.into(),
        Language::Go => tree_sitter_go::LANGUAGE.into(),
        Language::C => tree_sitter_c::LANGUAGE.into(),
        Language::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Language::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        Language::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Language::Html => tree_sitter_html::LANGUAGE.into(),
        Language::Css => tree_sitter_css::LANGUAGE.into(),
        Language::Other => return None,
    })
}

pub fn is_function_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_signature_item"
            | "function_definition"
            | "function_declaration"
            | "function_expression"
            | "generator_function_declaration"
            | "method_definition"
            | "method_declaration"
            | "method_signature"
            | "abstract_method_signature"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "destructor_declaration"
            | "local_function_statement"
            | "operator_declaration"
            | "func_literal"
    )
}

pub fn is_class_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class"
            | "class_definition"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class_specifier"
            | "struct_item"
            | "struct_specifier"
            | "union_specifier"
            | "interface_declaration"
            | "interface_definition"
            | "trait_item"
            | "trait_declaration"
            | "enum_item"
            | "enum_declaration"
            | "enum_specifier"
            | "enum_definition"
            | "object_declaration"
            | "record_declaration"
            | "namespace_definition"
            | "module"
    )
}

pub fn is_impl_kind(kind: &str) -> bool {
    matches!(kind, "impl_item" | "trait_impl" | "extension_declaration")
}

pub fn is_import_kind(kind: &str) -> bool {
    let lower = kind.to_ascii_lowercase();
    lower.contains("import")
        || matches!(
            kind,
            "use_declaration"
                | "preproc_include"
                | "using_directive"
                | "namespace_use_declaration"
                | "require_expression"
                | "include_expression"
                | "require_once_expression"
                | "include_once_expression"
        )
}

pub fn is_call_kind(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression"
            | "method_invocation"
            | "invocation_expression"
            | "function_call_expression"
            | "call"
            | "macro_invocation"
            | "object_creation_expression"
            | "new_expression"
            | "constructor_invocation"
    ) || kind.ends_with("_call_expression")
}

pub fn is_inheritance_kind(kind: &str) -> bool {
    matches!(
        kind,
        "extends_clause"
            | "class_heritage"
            | "superclass"
            | "super_interfaces"
            | "base_class_clause"
            | "base_list"
            | "implements_clause"
    )
}

pub fn symbol_kind_for(kind: &str) -> trics_core::models::SymbolKind {
    use trics_core::models::SymbolKind;
    if is_function_kind(kind) {
        SymbolKind::Function
    } else if kind.contains("interface") {
        SymbolKind::Interface
    } else if kind.contains("struct") {
        SymbolKind::Struct
    } else if kind.contains("trait") {
        SymbolKind::Trait
    } else if kind.contains("enum") {
        SymbolKind::Enum
    } else if kind.contains("class")
        || kind.contains("object_declaration")
        || kind.contains("record_declaration")
    {
        SymbolKind::Class
    } else if kind.contains("impl") {
        SymbolKind::Struct
    } else if kind.contains("namespace") || kind == "module" {
        SymbolKind::Module
    } else {
        SymbolKind::Other
    }
}

/// True when the node type is a container that gives methods a parent.
pub fn is_parent_kind(kind: &str) -> bool {
    is_class_kind(kind) || is_impl_kind(kind)
}

static JS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:from\s+|require\s*\(\s*|import\s*)["']([^"']+)["']"#).unwrap()
});
static PY_FROM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*from\s+([A-Za-z0-9_.]+)\s+import"#).unwrap());
static PY_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*import\s+([A-Za-z0-9_.]+)"#).unwrap());
static RUST_USE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)\b(?:use|mod)\s+([A-Za-z0-9_:{}* ,]+?);"#).unwrap());
static JAVA_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bimport\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;"#).unwrap());
static GO_IMPORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""([^"]+)""#).unwrap());
static CS_USING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\busing\s+([A-Za-z0-9_.]+)\s*;"#).unwrap());
static PHP_INCLUDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:require|include)(?:_once)?\s*\(?\s*["']([^"']+)["']"#).unwrap()
});
static C_INCLUDE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"#\s*include\s*[<"]([^>"]+)[>"]"#).unwrap());
static HTML_REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:src|href)\s*=\s*["']([^"'#]+)"#).unwrap());
static CSS_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"@import\s+(?:url\(\s*)?["']?([^"')]+)"#).unwrap());

/// Extract module specifiers from an import node's text.
pub fn import_specs(language: Language, text: &str) -> Vec<String> {
    let mut specs = Vec::new();
    match language {
        Language::Rust => {
            for capture in RUST_USE.captures_iter(text) {
                let raw = capture[1].trim();
                // `use a::{b, c}` -> a::b, a::c is not needed for file-level
                // dependency resolution; the module prefix is enough.
                let prefix = raw
                    .split("::")
                    .take_while(|part| !part.contains('{'))
                    .collect::<Vec<_>>();
                if !prefix.is_empty() {
                    specs.push(prefix.join("::"));
                }
                if let Some(module) = raw.strip_prefix("mod ") {
                    specs.push(module.trim().to_string());
                }
            }
            if text.trim_start().starts_with("mod ") {
                if let Some(name) = text.split_whitespace().nth(1) {
                    specs.push(name.trim_end_matches(';').to_string());
                }
            }
        }
        Language::JavaScript | Language::TypeScript | Language::Tsx => {
            for capture in JS_IMPORT.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
        }
        Language::Python => {
            for capture in PY_FROM.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
            for capture in PY_IMPORT.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
        }
        Language::Java => {
            for capture in JAVA_IMPORT.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
        }
        Language::Go => {
            for capture in GO_IMPORT.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
        }
        Language::CSharp => {
            for capture in CS_USING.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
        }
        Language::Php => {
            for capture in PHP_INCLUDE.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
        }
        Language::C | Language::Cpp => {
            for capture in C_INCLUDE.captures_iter(text) {
                specs.push(capture[1].to_string());
            }
        }
        Language::Html | Language::Css | Language::Other => {}
    }
    specs
}

/// Import references that are not attached to a tree-sitter import node.
pub fn whole_file_imports(language: Language, source: &str) -> Vec<String> {
    match language {
        Language::Html => HTML_REF
            .captures_iter(source)
            .map(|capture| capture[1].to_string())
            .collect(),
        Language::Css => CSS_IMPORT
            .captures_iter(source)
            .map(|capture| capture[1].trim().to_string())
            .collect(),
        _ => Vec::new(),
    }
}

/// Best-effort callee name from a call expression.
pub fn callee_name(text: &str) -> Option<String> {
    let head = text.split('(').next()?.trim();
    let head = head.strip_prefix("new ").unwrap_or(head);
    let candidate = head
        .rsplit("::")
        .next()
        .unwrap_or(head)
        .rsplit('.')
        .next()
        .unwrap_or(head)
        .rsplit("->")
        .next()
        .unwrap_or(head)
        .trim();
    let cleaned: String = candidate
        .chars()
        .filter(|ch| ch.is_alphanumeric() || *ch == '_')
        .collect();
    if cleaned.is_empty() || cleaned.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_languages_by_extension() {
        assert_eq!(Language::from_extension("ts"), Some(Language::TypeScript));
        assert_eq!(Language::from_extension("TSX"), Some(Language::Tsx));
        assert_eq!(Language::from_extension("hpp"), Some(Language::Cpp));
        assert_eq!(Language::from_extension("md"), None);
    }

    #[test]
    fn import_extraction_per_language() {
        assert_eq!(
            import_specs(Language::Rust, "use crate::auth::service;"),
            vec!["crate::auth::service"]
        );
        assert_eq!(
            import_specs(Language::TypeScript, "import { x } from './auth/service'"),
            vec!["./auth/service"]
        );
        assert_eq!(
            import_specs(Language::Python, "from .auth import service\nimport os"),
            vec![".auth", "os"]
        );
        assert_eq!(
            import_specs(Language::C, "#include \"auth.h\""),
            vec!["auth.h"]
        );
    }

    #[test]
    fn callee_names_are_cleaned() {
        assert_eq!(callee_name("crate::auth::login("), Some("login".into()));
        assert_eq!(callee_name("object.save()"), Some("save".into()));
        assert_eq!(callee_name("new Type()"), Some("Type".into()));
    }
}
