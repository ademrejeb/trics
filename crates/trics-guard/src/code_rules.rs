//! Native static security rules. These are high-signal regex heuristics over
//! real source text; each finding states its confidence and remains marked as a
//! heuristic where the context cannot be proven.

use std::sync::LazyLock;

use regex::Regex;
use trics_core::models::{Confidence, Engine, Finding, Language, Severity};

use crate::secrets::redact_line;

struct Rule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    confidence: Confidence,
    languages: &'static [Language],
    regex: Regex,
    description: &'static str,
    remediation: &'static str,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let all: &[Language] = &[];
    let mut rules = Vec::new();
    let mut add = |id,
                   title,
                   severity,
                   confidence,
                   languages: &'static [Language],
                   pattern: &str,
                   description,
                   remediation| {
        rules.push(Rule {
            id,
            title,
            severity,
            confidence,
            languages,
            regex: Regex::new(pattern).expect("static code regex"),
            description,
            remediation,
        });
    };
    add(
        "GUARD-PY-EVAL",
        "Dynamic code evaluation",
        Severity::Critical,
        Confidence::High,
        &[Language::Python],
        r"\beval\s*\(",
        "eval executes arbitrary Python. If any part is attacker-controlled it is remote code execution.",
        "Replace eval with an explicit parser or a fixed dispatch table.",
    );
    add(
        "GUARD-PY-EXEC",
        "Dynamic code execution",
        Severity::High,
        Confidence::High,
        &[Language::Python],
        r"\bexec\s*\(",
        "exec executes arbitrary Python statements.",
        "Avoid exec; use structured data and explicit functions.",
    );
    add(
        "GUARD-PY-PICKLE",
        "Unsafe deserialization",
        Severity::High,
        Confidence::High,
        &[Language::Python],
        r"\b(?:pickle|cPickle)\.loads?\s*\(",
        "Unpickling untrusted data can execute code.",
        "Use JSON or a schema-validated format for untrusted input.",
    );
    add(
        "GUARD-PY-YAML",
        "Unsafe YAML loading",
        Severity::High,
        Confidence::Medium,
        &[Language::Python],
        r"\byaml\.load\s*\(",
        "yaml.load can construct arbitrary Python objects unless a safe loader is used.",
        "Use yaml.safe_load or yaml.load(..., Loader=SafeLoader).",
    );
    add(
        "GUARD-PY-SHELL",
        "Subprocess with a shell",
        Severity::High,
        Confidence::High,
        &[Language::Python],
        r"subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True",
        "shell=True interprets the command through a shell, enabling injection when arguments are dynamic.",
        "Pass an argument list and leave shell=False.",
    );
    add(
        "GUARD-PY-OS-COMMAND",
        "OS command execution",
        Severity::Medium,
        Confidence::Medium,
        &[Language::Python],
        r"\bos\.(?:system|popen)\s*\(",
        "os.system/popen invoke a shell and are injection-prone with dynamic input.",
        "Use subprocess with an argument list and validation.",
    );
    add(
        "GUARD-PY-SQL-CONCAT",
        "SQL built by string construction",
        Severity::High,
        Confidence::Medium,
        &[Language::Python],
        r#"(?:execute|executemany)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:\+|%)|["'][^"']*["']\s*\.\s*format)"#,
        "SQL assembled from strings can be injectable when values come from users.",
        "Use parameterized queries (placeholders plus a parameter tuple).",
    );
    add(
        "GUARD-JS-EVAL",
        "Dynamic code evaluation",
        Severity::High,
        Confidence::High,
        &[Language::JavaScript, Language::TypeScript, Language::Tsx],
        r"\beval\s*\(",
        "eval executes arbitrary JavaScript in the current context.",
        "Avoid eval; parse data explicitly or use a sandboxed library.",
    );
    add(
        "GUARD-JS-NEW-FUNCTION",
        "Dynamic function construction",
        Severity::High,
        Confidence::High,
        &[Language::JavaScript, Language::TypeScript, Language::Tsx],
        r"new\s+Function\s*\(",
        "new Function compiles a string into executable code.",
        "Remove dynamic function construction; use a dispatch map.",
    );
    add(
        "GUARD-JS-CHILD-PROCESS",
        "Shell-capable child process",
        Severity::High,
        Confidence::Medium,
        &[Language::JavaScript, Language::TypeScript, Language::Tsx],
        r"child_process\s*\.\s*(?:exec|execSync)\s*\(",
        "exec/execSync run a shell command; dynamic input enables command injection.",
        "Use execFile/spawn with an argument array and validate inputs.",
    );
    add(
        "GUARD-JS-INNERHTML",
        "Unsafe HTML injection",
        Severity::Medium,
        Confidence::Medium,
        &[Language::JavaScript, Language::TypeScript, Language::Tsx],
        r"\.innerHTML\s*=",
        "Assigning untrusted data to innerHTML can lead to cross-site scripting.",
        "Use textContent or a sanitizer with a strict allowlist.",
    );
    add(
        "GUARD-JS-SQL",
        "SQL template interpolation",
        Severity::High,
        Confidence::Medium,
        &[Language::JavaScript, Language::TypeScript, Language::Tsx],
        r"(?:query|execute)\s*\(\s*`[^`]*\$\{",
        "Interpolating values into SQL can be injectable.",
        "Use parameterized queries from your database driver.",
    );
    add(
        "GUARD-WEAK-HASH",
        "Weak cryptographic hash",
        Severity::Medium,
        Confidence::Medium,
        all,
        r#"(?:createHash\s*\(\s*["'](?:md5|sha1)|hashlib\.(?:md5|sha1)|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)|md5\s*\()"#,
        "MD5/SHA-1 are unsuitable for security-sensitive integrity or passwords.",
        "Use SHA-256+ for integrity and Argon2id/bcrypt for passwords.",
    );
    add(
        "GUARD-JAVA-DESERIALIZE",
        "Unsafe Java deserialization",
        Severity::High,
        Confidence::High,
        &[Language::Java],
        r"(?:new\s+ObjectInputStream\s*\(|\.readObject\s*\()",
        "Deserializing untrusted Java objects can lead to remote code execution.",
        "Avoid Java native serialization for untrusted data; use a safe format with allowlists.",
    );
    add(
        "GUARD-JAVA-RUNTIME-EXEC",
        "Runtime command execution",
        Severity::High,
        Confidence::Medium,
        &[Language::Java],
        r"Runtime\.getRuntime\(\)\.exec\s*\(",
        "Runtime.exec invokes an OS command; dynamic input enables injection.",
        "Use ProcessBuilder with an argument list and validation.",
    );
    add(
        "GUARD-CS-DESERIALIZE",
        "Unsafe .NET deserialization",
        Severity::High,
        Confidence::High,
        &[Language::CSharp],
        r"BinaryFormatter",
        "BinaryFormatter deserialization of untrusted data is dangerous and obsolete.",
        "Use System.Text.Json with explicit types or a safe serializer.",
    );
    add(
        "GUARD-RUST-UNSAFE",
        "Unsafe Rust block",
        Severity::Low,
        Confidence::Low,
        &[Language::Rust],
        r"\bunsafe\s*\{",
        "unsafe blocks bypass Rust's memory guarantees. This is not automatically a vulnerability.",
        "Justify the safety invariants with a comment and review the block.",
    );
    add(
        "GUARD-C-UNSAFE-STRING",
        "Unbounded C string function",
        Severity::High,
        Confidence::Medium,
        &[Language::C, Language::Cpp],
        r"\b(?:strcpy|strcat|gets|sprintf)\s*\(",
        "These functions do not bound writes and are a classic buffer-overflow source.",
        "Use strlcpy/strlcat/snprintf or a bounds-checked abstraction.",
    );
    add(
        "GUARD-C-SHELL",
        "OS command execution",
        Severity::Medium,
        Confidence::Medium,
        &[Language::C, Language::Cpp],
        r"\b(?:system|popen)\s*\(",
        "system/popen invoke a shell; dynamic input enables command injection.",
        "Use execve/posix_spawn with an argument array and validate inputs.",
    );
    add(
        "GUARD-GO-EXEC",
        "External command execution",
        Severity::Low,
        Confidence::Low,
        &[Language::Go],
        r"exec\.Command\s*\(",
        "exec.Command is legitimate but must not receive unvalidated user input.",
        "Validate arguments and avoid shell wrappers.",
    );
    add(
        "GUARD-PHP-EVAL",
        "Dynamic code evaluation",
        Severity::High,
        Confidence::High,
        &[Language::Php],
        r"\beval\s*\(",
        "eval executes arbitrary PHP.",
        "Remove eval; use explicit dispatch.",
    );
    add(
        "GUARD-PHP-UNSERIALIZE",
        "Unsafe PHP deserialization",
        Severity::High,
        Confidence::High,
        &[Language::Php],
        r"\bunserialize\s*\(",
        "unserialize on untrusted input can instantiate arbitrary classes.",
        "Use json_decode with explicit validation.",
    );
    add(
        "GUARD-TLS-VERIFY",
        "TLS verification disabled",
        Severity::High,
        Confidence::High,
        all,
        r"(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)",
        "Disabling certificate verification removes protection against man-in-the-middle attacks.",
        "Enable certificate verification and trust the correct CA.",
    );
    rules
});

pub fn scan_file(project_id: &str, path: &str, content: &str) -> Vec<Finding> {
    let language = path
        .rsplit_once('.')
        .and_then(|(_, extension)| Language::from_extension(extension))
        .unwrap_or(Language::Other);
    let mut findings = Vec::new();
    for (index, line) in content.lines().enumerate() {
        if line.trim_start().starts_with("//") || line.trim_start().starts_with('#') {
            continue;
        }
        for rule in RULES.iter() {
            if !rule.languages.is_empty() && !rule.languages.contains(&language) {
                continue;
            }
            if rule.id == "GUARD-PY-YAML"
                && (line.contains("SafeLoader") || line.contains("safe_load"))
            {
                continue;
            }
            if !rule.regex.is_match(line) {
                continue;
            }
            let mut finding = Finding::new(
                project_id,
                Engine::Guard,
                rule.id,
                rule.title,
                rule.severity,
                rule.confidence,
            )
            .with_location(path, index as u32 + 1)
            .with_evidence(redact_line(line))
            .with_remediation(rule.remediation);
            finding.description = rule.description.to_string();
            finding.references = vec![
                "https://owasp.org/www-project-top-ten/".to_string(),
                "https://cwe.mitre.org/".to_string(),
            ];
            finding.fingerprint();
            findings.push(finding);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_eval_and_shell_are_detected() {
        let findings = scan_file(
            "p",
            "app.py",
            "eval(user_input)\nsubprocess.run(cmd, shell=True)\n",
        );
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "GUARD-PY-EVAL"));
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "GUARD-PY-SHELL"));
    }

    #[test]
    fn safe_yaml_loader_is_not_flagged() {
        let findings = scan_file("p", "app.py", "yaml.load(data, Loader=yaml.SafeLoader)\n");
        assert!(findings.is_empty());
        let findings = scan_file("p", "app.py", "yaml.load(data)\n");
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "GUARD-PY-YAML"));
    }

    #[test]
    fn typescript_innerhtml_is_flagged() {
        let findings = scan_file("p", "view.ts", "element.innerHTML = userInput;\n");
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "GUARD-JS-INNERHTML"));
    }

    #[test]
    fn evidence_is_redacted_for_secret_like_lines() {
        let findings = scan_file(
            "p",
            "app.py",
            "token = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\"\n",
        );
        for finding in &findings {
            assert!(!finding
                .evidence
                .contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        }
    }

    #[test]
    fn language_scoping_prevents_cross_language_noise() {
        let rust = scan_file("p", "main.rs", "eval(x)\n");
        assert!(!rust
            .iter()
            .any(|finding| finding.rule_id == "GUARD-JS-EVAL"));
    }
}
