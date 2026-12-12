//! Dependency inventory and OSV vulnerability checks.
//!
//! Network use is explicit and optional. If OSV cannot be reached, the report
//! says so instead of claiming a clean dependency scan.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use trics_core::config::Config;
use trics_core::errors::TricsResult;
use trics_core::models::{
    Confidence, DependencyInventory, DependencyPackage, Engine, Finding, Severity,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsvStatus {
    pub enabled: bool,
    pub available: bool,
    pub offline: bool,
    pub checked_packages: usize,
    pub cached_packages: usize,
    pub unchecked_packages: usize,
    pub vulnerabilities: usize,
    pub source: String,
    pub message: String,
}

impl OsvStatus {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            available: false,
            offline: false,
            checked_packages: 0,
            cached_packages: 0,
            unchecked_packages: 0,
            vulnerabilities: 0,
            source: "disabled".to_string(),
            message: "Dependency vulnerability checks were disabled.".to_string(),
        }
    }
}

pub struct OsvResult {
    pub findings: Vec<Finding>,
    pub status: OsvStatus,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CachedVulnerability {
    id: String,
    summary: String,
    severity: String,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    checked_at: i64,
    #[serde(default)]
    vulns: Vec<CachedVulnerability>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OsvCache {
    entries: HashMap<String, CacheEntry>,
}

pub fn scan_inventory(root: &Path) -> TricsResult<DependencyInventory> {
    let mut inventory = DependencyInventory::empty();
    let mut files = Vec::new();
    collect_lockfiles(root, &mut files)?;
    let mut cargo_direct = HashSet::new();
    let mut npm_direct = HashSet::new();
    let mut go_direct = HashSet::new();

    // Direct dependencies (best effort).
    for path in &files {
        if path.file_name().and_then(|name| name.to_str()) == Some("Cargo.toml") {
            if let Ok(text) = std::fs::read_to_string(path) {
                collect_cargo_direct(&text, &mut cargo_direct);
            }
        }
        if path.file_name().and_then(|name| name.to_str()) == Some("package.json") {
            if let Ok(text) = std::fs::read_to_string(path) {
                collect_npm_direct(&text, &mut npm_direct);
            }
        }
        if path.file_name().and_then(|name| name.to_str()) == Some("go.mod") {
            if let Ok(text) = std::fs::read_to_string(path) {
                collect_go_direct(&text, &mut go_direct);
            }
        }
    }

    for path in files {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        let relative = path
            .strip_prefix(root)
            .map(|value| value.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| path.to_string_lossy().replace('\\', "/"));
        let Ok(content) = std::fs::read_to_string(&path) else {
            inventory.warnings.push(format!("cannot read {relative}"));
            continue;
        };
        if !matches!(
            name,
            "Cargo.lock"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "requirements.txt"
                | "Pipfile.lock"
                | "poetry.lock"
                | "go.sum"
                | "pom.xml"
                | "gradle.lockfile"
                | "packages.lock.json"
                | "composer.lock"
        ) && !name.starts_with("requirements")
        {
            continue;
        }
        inventory.lockfiles.push(relative.clone());
        match name {
            "Cargo.lock" => parse_cargo_lock(&content, &relative, &cargo_direct, &mut inventory),
            "package-lock.json" => {
                parse_package_lock(&content, &relative, &npm_direct, &mut inventory)
            }
            "yarn.lock" => parse_yarn_lock(&content, &relative, &npm_direct, &mut inventory),
            "pnpm-lock.yaml" => {
                inventory.warnings.push(format!(
                    "{relative}: pnpm lockfile parsing is not implemented; pnpm packages were not inventoried"
                ));
            }
            "Pipfile.lock" => parse_pipfile_lock(&content, &relative, &mut inventory),
            "poetry.lock" => parse_poetry_lock(&content, &relative, &mut inventory),
            "go.sum" => parse_go_sum(&content, &relative, &go_direct, &mut inventory),
            "pom.xml" => parse_pom(&content, &relative, &mut inventory),
            "gradle.lockfile" => parse_gradle_lock(&content, &relative, &mut inventory),
            "packages.lock.json" => parse_nuget_lock(&content, &relative, &mut inventory),
            "composer.lock" => parse_composer_lock(&content, &relative, &mut inventory),
            other if other.starts_with("requirements") => {
                parse_requirements(&content, &relative, &mut inventory)
            }
            _ => {}
        }
    }
    inventory.packages.sort_by(|left, right| {
        (&left.ecosystem, &left.name, &left.version).cmp(&(
            &right.ecosystem,
            &right.name,
            &right.version,
        ))
    });
    inventory.packages.dedup_by(|left, right| {
        left.ecosystem == right.ecosystem
            && left.name == right.name
            && left.version == right.version
            && left.source_file == right.source_file
    });
    if inventory.lockfiles.is_empty() {
        inventory
            .warnings
            .push("no supported dependency lockfiles were found".to_string());
    }
    Ok(inventory)
}

fn collect_lockfiles(root: &Path, files: &mut Vec<PathBuf>) -> TricsResult<()> {
    let mut builder = ignore::WalkBuilder::new(root);
    builder.hidden(false).git_ignore(true).git_global(false);
    let skip = [
        "node_modules",
        "target",
        "vendor",
        "venv",
        ".venv",
        "__pycache__",
        ".git",
        "dist",
        "build",
    ];
    for entry in builder.build().flatten() {
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        if path
            .components()
            .any(|component| skip.contains(&component.as_os_str().to_string_lossy().as_ref()))
        {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if matches!(
            name,
            "Cargo.lock"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "Pipfile.lock"
                | "poetry.lock"
                | "go.sum"
                | "pom.xml"
                | "gradle.lockfile"
                | "packages.lock.json"
                | "composer.lock"
                | "Cargo.toml"
                | "package.json"
                | "go.mod"
        ) || name.starts_with("requirements")
        {
            files.push(path.to_path_buf());
        }
    }
    Ok(())
}

fn add(
    inventory: &mut DependencyInventory,
    ecosystem: &str,
    name: &str,
    version: &str,
    direct: bool,
    source: &str,
) {
    let name = name.trim();
    let version = version.trim().trim_start_matches('=').trim();
    if name.is_empty() || version.is_empty() || version.contains("${") {
        return;
    }
    inventory.packages.push(DependencyPackage {
        project_id: String::new(),
        ecosystem: ecosystem.to_string(),
        name: name.to_string(),
        version: version.to_string(),
        direct,
        source_file: source.to_string(),
    });
}

fn collect_cargo_direct(text: &str, direct: &mut HashSet<String>) {
    if let Ok(value) = toml::from_str::<toml::Value>(text) {
        for table in [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "workspace",
        ] {
            if let Some(map) = value.get(table).and_then(|value| value.as_table()) {
                let map = if table == "workspace" {
                    map.get("dependencies")
                        .and_then(|value| value.as_table())
                        .unwrap_or(map)
                } else {
                    map
                };
                for key in map.keys() {
                    direct.insert(key.to_ascii_lowercase());
                }
            }
        }
    }
}

fn collect_npm_direct(text: &str, direct: &mut HashSet<String>) {
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        for table in ["dependencies", "devDependencies", "peerDependencies"] {
            if let Some(map) = value.get(table).and_then(Value::as_object) {
                for key in map.keys() {
                    direct.insert(key.clone());
                }
            }
        }
    }
}

fn collect_go_direct(text: &str, direct: &mut HashSet<String>) {
    let mut in_block = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("require (") {
            in_block = true;
            continue;
        }
        if in_block && line == ")" {
            in_block = false;
            continue;
        }
        if line.starts_with("require ") || in_block {
            let body = line.strip_prefix("require ").unwrap_or(line);
            if let Some(module) = body.split_whitespace().next() {
                direct.insert(module.to_string());
            }
        }
    }
}

fn parse_cargo_lock(
    text: &str,
    source: &str,
    direct: &HashSet<String>,
    inventory: &mut DependencyInventory,
) {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: String,
    }
    match toml::from_str::<Lock>(text) {
        Ok(lock) => {
            for package in lock.package {
                add(
                    inventory,
                    "cargo",
                    &package.name,
                    &package.version,
                    direct.contains(&package.name.to_ascii_lowercase()),
                    source,
                );
            }
        }
        Err(error) => inventory
            .warnings
            .push(format!("{source}: cannot parse Cargo.lock: {error}")),
    }
}

fn parse_package_lock(
    text: &str,
    source: &str,
    direct: &HashSet<String>,
    inventory: &mut DependencyInventory,
) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        inventory
            .warnings
            .push(format!("{source}: invalid package-lock.json"));
        return;
    };
    if let Some(packages) = value.get("packages").and_then(Value::as_object) {
        for (path, info) in packages {
            if path.is_empty() {
                continue;
            }
            let name = info
                .get("name")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    path.rsplit("node_modules/")
                        .next()
                        .unwrap_or(path)
                        .trim_start_matches("node_modules/")
                        .to_string()
                });
            let version = info.get("version").and_then(Value::as_str).unwrap_or("");
            if !name.is_empty() && !version.is_empty() {
                add(
                    inventory,
                    "npm",
                    &name,
                    version,
                    direct.contains(&name),
                    source,
                );
            }
        }
        return;
    }
    if let Some(dependencies) = value.get("dependencies").and_then(Value::as_object) {
        for (name, info) in dependencies {
            let version = info.get("version").and_then(Value::as_str).unwrap_or("");
            add(
                inventory,
                "npm",
                name,
                version,
                direct.contains(name),
                source,
            );
        }
    }
}

fn parse_yarn_lock(
    text: &str,
    source: &str,
    direct: &HashSet<String>,
    inventory: &mut DependencyInventory,
) {
    let mut pending: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && line.contains('@') && line.trim_end().ends_with(':') {
            let key = line.trim().trim_end_matches(':').trim_matches('"');
            let name = key.rsplit_once('@').map(|(name, _)| name).unwrap_or(key);
            pending = Some(name.trim_matches('"').to_string());
        } else if let Some(name) = &pending {
            if let Some(version) = line.trim().strip_prefix("version ") {
                let version = version.trim().trim_matches('"');
                add(
                    inventory,
                    "npm",
                    name,
                    version,
                    direct.contains(name),
                    source,
                );
                pending = None;
            }
        }
    }
}

fn parse_requirements(text: &str, source: &str, inventory: &mut DependencyInventory) {
    let mut unpinned = 0;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty()
            || line.starts_with('-')
            || line.starts_with("git+")
            || line.starts_with("http")
            || line.contains('@')
        {
            continue;
        }
        if let Some((name, version)) = line.split_once("==") {
            let name = name.split('[').next().unwrap_or(name).trim();
            add(inventory, "pypi", name, version, true, source);
        } else if let Some((name, version)) = line.split_once("===") {
            add(inventory, "pypi", name.trim(), version, true, source);
        } else {
            unpinned += 1;
        }
    }
    if unpinned > 0 {
        inventory.warnings.push(format!(
            "{source}: {unpinned} unpinned requirement(s) skipped (exact versions are required for vulnerability matching)"
        ));
    }
}

fn parse_pipfile_lock(text: &str, source: &str, inventory: &mut DependencyInventory) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        inventory
            .warnings
            .push(format!("{source}: invalid Pipfile.lock"));
        return;
    };
    for table in ["default", "develop"] {
        if let Some(map) = value.get(table).and_then(Value::as_object) {
            for (name, info) in map {
                let version = info.get("version").and_then(Value::as_str).unwrap_or("");
                add(inventory, "pypi", name, version, table == "default", source);
            }
        }
    }
}

fn parse_poetry_lock(text: &str, source: &str, inventory: &mut DependencyInventory) {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: String,
    }
    if let Ok(lock) = toml::from_str::<Lock>(text) {
        for package in lock.package {
            add(
                inventory,
                "pypi",
                &package.name,
                &package.version,
                false,
                source,
            );
        }
    } else {
        inventory
            .warnings
            .push(format!("{source}: cannot parse poetry.lock"));
    }
}

fn parse_go_sum(
    text: &str,
    source: &str,
    direct: &HashSet<String>,
    inventory: &mut DependencyInventory,
) {
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let module = parts[0];
        let version = parts[1].trim_end_matches("/go.mod");
        add(
            inventory,
            "go",
            module,
            version,
            direct.contains(module),
            source,
        );
    }
}

fn parse_pom(text: &str, source: &str, inventory: &mut DependencyInventory) {
    let dependency = regex::Regex::new(
        r"(?s)<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>",
    )
    .expect("static regex");
    for capture in dependency.captures_iter(text) {
        let name = format!("{}:{}", &capture[1], &capture[2]);
        add(inventory, "maven", name.trim(), &capture[3], true, source);
    }
}

fn parse_gradle_lock(text: &str, source: &str, inventory: &mut DependencyInventory) {
    for line in text.lines() {
        let line = line.split('=').next().unwrap_or("").trim();
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 {
            let name = format!("{}:{}", parts[0], parts[1]);
            add(inventory, "maven", &name, parts[2], true, source);
        }
    }
}

fn parse_nuget_lock(text: &str, source: &str, inventory: &mut DependencyInventory) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let Some(frameworks) = value.get("dependencies").and_then(Value::as_object) else {
        return;
    };
    for framework in frameworks.values() {
        if let Some(map) = framework.as_object() {
            for (name, info) in map {
                let version = info.get("resolved").and_then(Value::as_str).unwrap_or("");
                add(inventory, "nuget", name, version, false, source);
            }
        }
    }
}

fn parse_composer_lock(text: &str, source: &str, inventory: &mut DependencyInventory) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    for table in ["packages", "packages-dev"] {
        if let Some(items) = value.get(table).and_then(Value::as_array) {
            for item in items {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                let version = item.get("version").and_then(Value::as_str).unwrap_or("");
                add(
                    inventory,
                    "packagist",
                    name,
                    version,
                    table == "packages",
                    source,
                );
            }
        }
    }
}

// ---- OSV -----------------------------------------------------------------

pub fn scan_vulnerabilities(
    project_id: &str,
    inventory: &DependencyInventory,
    config: &Config,
    cache_dir: &Path,
    offline: bool,
    refresh: bool,
) -> OsvResult {
    let mut status = OsvStatus {
        enabled: config.guard.osv.enabled,
        offline,
        source: if offline { "cache" } else { "osv.dev" }.to_string(),
        ..OsvStatus::default()
    };
    if !config.guard.osv.enabled {
        return OsvResult {
            findings: Vec::new(),
            status: OsvStatus::disabled(),
            warnings: Vec::new(),
        };
    }
    let cache_path = cache_dir.join("osv-cache.json");
    let mut cache = read_cache(&cache_path);
    let mut warnings = Vec::new();
    let now = chrono::Utc::now().timestamp();
    let ttl = (config.guard.osv.cache_ttl_hours * 3600) as i64;

    let mut unique: BTreeMap<String, &DependencyPackage> = BTreeMap::new();
    for package in &inventory.packages {
        unique.entry(package_key(package)).or_insert(package);
    }
    if unique.is_empty() {
        status.message =
            "No dependency lockfiles were found; vulnerability status is unknown.".to_string();
        return OsvResult {
            findings: Vec::new(),
            status,
            warnings,
        };
    }

    let fresh = |entry: &CacheEntry| !refresh && now - entry.checked_at < ttl;
    let mut to_query = Vec::new();
    let mut cached_packages = 0usize;
    for key in unique.keys() {
        match cache.entries.get(key) {
            Some(entry) if offline || fresh(entry) => cached_packages += 1,
            _ => to_query.push(key.clone()),
        }
    }

    if offline {
        let unchecked = unique.len() - cached_packages;
        status.cached_packages = cached_packages;
        status.unchecked_packages = unchecked;
        status.available = unchecked == 0;
        status.message = if unchecked == 0 {
            format!(
                "Offline mode: all {} package versions came from the OSV cache.",
                cached_packages
            )
        } else {
            format!(
                "Offline mode: {cached_packages} package version(s) checked from cache; {unchecked} could not be checked. The dependency scan is not complete."
            )
        };
        if cached_packages > 0 {
            warnings.push(
                "OSV cache may be stale; freshness depends on guard.osv.cache_ttl_hours."
                    .to_string(),
            );
        }
    } else if !to_query.is_empty() {
        let endpoint = config.guard.osv.endpoint.clone();
        let timeout = Duration::from_secs(config.guard.osv.timeout_seconds);
        let agent = ureq::AgentBuilder::new().timeout(timeout).build();
        let mut failed: Option<String> = None;
        for chunk in to_query.chunks(200) {
            let queries: Vec<Value> = chunk
                .iter()
                .filter_map(|key| unique.get(key).map(|package| (key, *package)))
                .map(|(_, package)| {
                    serde_json::json!({
                        "package": {
                            "ecosystem": osv_ecosystem(&package.ecosystem),
                            "name": package.name,
                        },
                        "version": package.version,
                    })
                })
                .collect();
            let body = serde_json::json!({ "queries": queries });
            match agent.post(&endpoint).send_json(body) {
                Ok(response) => match response.into_json::<Value>() {
                    Ok(value) => {
                        let results = parse_osv_response(&value, chunk.len());
                        for (index, key) in chunk.iter().enumerate() {
                            let vulns = results.get(index).cloned().unwrap_or_default();
                            cache.entries.insert(
                                key.clone(),
                                CacheEntry {
                                    checked_at: now,
                                    vulns,
                                },
                            );
                        }
                    }
                    Err(error) => {
                        failed = Some(format!("OSV response was not valid JSON: {error}"));
                        break;
                    }
                },
                Err(error) => {
                    failed = Some(format!("OSV request failed: {error}"));
                    break;
                }
            }
        }
        if let Some(error) = failed {
            status.available = false;
            warnings.push(error.clone());
            // Fall back to any cache we have, but say it is stale.
            let fallback = unique
                .keys()
                .filter(|key| cache.entries.contains_key(*key))
                .count();
            status.cached_packages = fallback;
            status.unchecked_packages = unique.len() - fallback;
            status.message = format!(
                "{error}. {fallback} cached version(s) used; {} could not be checked. Do not treat this as a clean dependency scan.",
                unique.len() - fallback
            );
        } else {
            status.available = true;
            status.checked_packages = to_query.len();
            status.cached_packages = cached_packages;
            status.message = format!(
                "Queried OSV for {} package version(s); {} served from cache.",
                to_query.len(),
                cached_packages
            );
        }
        if let Err(error) = write_cache(&cache_path, &cache) {
            warnings.push(format!("could not write OSV cache: {error}"));
        }
    } else {
        status.available = true;
        status.cached_packages = cached_packages;
        status.message = format!(
            "All {} package versions were served from a fresh OSV cache.",
            cached_packages
        );
    }

    let mut findings = Vec::new();
    for package in unique.values() {
        let key = package_key(package);
        let Some(entry) = cache.entries.get(&key) else {
            continue;
        };
        for vulnerability in &entry.vulns {
            let severity = parse_severity(&vulnerability.severity);
            let mut finding = Finding::new(
                project_id,
                Engine::Guard,
                format!("OSV-{}", vulnerability.id),
                if vulnerability.summary.is_empty() {
                    format!("Vulnerable dependency {}", vulnerability.id)
                } else {
                    vulnerability.summary.clone()
                },
                severity,
                Confidence::High,
            )
            .with_location(package.source_file.clone(), 1)
            .with_evidence(format!(
                "{}@{} [{}]",
                package.name, package.version, package.ecosystem
            ))
            .with_remediation(
                vulnerability
                    .fixed
                    .as_ref()
                    .map(|fixed| format!("Upgrade {} to {fixed} or later.", package.name))
                    .unwrap_or_else(|| {
                        format!("Upgrade {} past the affected versions.", package.name)
                    }),
            );
            finding.description = format!(
                "OSV reports {} affecting {}@{}. Source: {}.",
                vulnerability.id, package.name, package.version, package.source_file
            );
            finding.references = vulnerability.references.clone();
            finding.fingerprint();
            findings.push(finding);
        }
    }
    status.vulnerabilities = findings.len();
    OsvResult {
        findings,
        status,
        warnings,
    }
}

fn package_key(package: &DependencyPackage) -> String {
    format!(
        "{}:{}@{}",
        osv_ecosystem(&package.ecosystem),
        package.name,
        package.version
    )
}

fn osv_ecosystem(ecosystem: &str) -> &str {
    match ecosystem {
        "cargo" => "crates.io",
        "npm" => "npm",
        "pypi" => "PyPI",
        "maven" => "Maven",
        "go" => "Go",
        "nuget" => "NuGet",
        "packagist" => "Packagist",
        other => other,
    }
}

fn read_cache(path: &Path) -> OsvCache {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<OsvCache>(&text).ok())
        .unwrap_or_default()
}

fn write_cache(path: &Path, cache: &OsvCache) -> TricsResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, serde_json::to_string(cache)?)?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

/// Parse the OSV batch response into cached vulnerabilities for each query.
pub(crate) fn parse_osv_response(value: &Value, expected: usize) -> Vec<Vec<CachedVulnerability>> {
    let mut output = vec![Vec::new(); expected];
    let Some(results) = value.get("results").and_then(Value::as_array) else {
        return output;
    };
    for (index, result) in results.iter().enumerate().take(expected) {
        let Some(vulns) = result.get("vulns").and_then(Value::as_array) else {
            continue;
        };
        for vuln in vulns {
            let id = vuln
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if id.is_empty() {
                continue;
            }
            let summary = vuln
                .get("summary")
                .and_then(Value::as_str)
                .or_else(|| vuln.get("details").and_then(Value::as_str))
                .unwrap_or("")
                .chars()
                .take(300)
                .collect::<String>();
            let severity = vuln
                .get("database_specific")
                .and_then(|value| value.get("severity"))
                .and_then(Value::as_str)
                .or_else(|| {
                    vuln.get("ecosystem_specific")
                        .and_then(|value| value.get("severity"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("MEDIUM")
                .to_uppercase();
            let fixed = fixed_version(vuln);
            let references = vuln
                .get("references")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.get("url").and_then(Value::as_str))
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            output[index].push(CachedVulnerability {
                id,
                summary,
                severity,
                fixed,
                references,
            });
        }
    }
    output
}

fn fixed_version(vuln: &Value) -> Option<String> {
    let affected = vuln.get("affected")?.as_array()?;
    for item in affected {
        if let Some(ranges) = item.get("ranges").and_then(Value::as_array) {
            for range in ranges {
                if let Some(events) = range.get("events").and_then(Value::as_array) {
                    for event in events {
                        if let Some(fixed) = event.get("fixed").and_then(Value::as_str) {
                            return Some(fixed.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn parse_severity(value: &str) -> Severity {
    match value.to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MODERATE" | "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Medium,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventories_cargo_npm_python_and_go() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "serde"
version = "1.0.0"
[[package]]
name = "local-crate"
version = "0.1.0"
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[dependencies]\nserde = \"1\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages":{"":{"name":"root"},"node_modules/lodash":{"version":"4.17.20"}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"lodash":"4.17.20"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("requirements.txt"),
            "django==4.2.0\nflask>=2\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("go.sum"),
            "github.com/gin-gonic/gin v1.9.0 h1:abc\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module x\n\nrequire github.com/gin-gonic/gin v1.9.0\n",
        )
        .unwrap();
        let inventory = scan_inventory(dir.path()).unwrap();
        assert!(inventory
            .packages
            .iter()
            .any(|package| package.name == "serde" && package.direct));
        assert!(inventory
            .packages
            .iter()
            .any(|package| package.name == "lodash" && package.direct));
        assert!(inventory
            .packages
            .iter()
            .any(|package| package.name == "django" && package.ecosystem == "pypi"));
        assert!(inventory
            .packages
            .iter()
            .any(|package| package.name == "github.com/gin-gonic/gin"));
        assert!(inventory
            .warnings
            .iter()
            .any(|warning| warning.contains("unpinned")));
    }

    #[test]
    fn parses_osv_batch_response_and_fixed_version() {
        let value: Value = serde_json::from_str(
            r#"{"results":[{"vulns":[{"id":"GHSA-1","summary":"bad package","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}],"references":[{"url":"https://example.com/advisory"}]}]},{}]}"#,
        )
        .unwrap();
        let parsed = parse_osv_response(&value, 2);
        assert_eq!(parsed[0].len(), 1);
        assert_eq!(parsed[0][0].severity, "HIGH");
        assert_eq!(parsed[0][0].fixed.as_deref(), Some("1.2.3"));
        assert!(parsed[1].is_empty());
    }

    #[test]
    fn offline_without_cache_is_explicitly_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let mut inventory = DependencyInventory::empty();
        inventory.packages.push(DependencyPackage {
            project_id: "p".into(),
            ecosystem: "cargo".into(),
            name: "openssl".into(),
            version: "0.1.0".into(),
            direct: true,
            source_file: "Cargo.lock".into(),
        });
        let result =
            scan_vulnerabilities("p", &inventory, &Config::default(), dir.path(), true, false);
        assert!(!result.status.available);
        assert!(result.status.message.contains("could not be checked"));
    }

    #[test]
    fn offline_cache_produces_findings() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = OsvCache::default();
        cache.entries.insert(
            "crates.io:openssl@0.1.0".into(),
            CacheEntry {
                checked_at: chrono::Utc::now().timestamp(),
                vulns: vec![CachedVulnerability {
                    id: "RUSTSEC-1".into(),
                    summary: "vulnerable".into(),
                    severity: "CRITICAL".into(),
                    fixed: Some("0.2.0".into()),
                    references: vec![],
                }],
            },
        );
        write_cache(&dir.path().join("osv-cache.json"), &cache).unwrap();
        let mut inventory = DependencyInventory::empty();
        inventory.packages.push(DependencyPackage {
            project_id: "p".into(),
            ecosystem: "cargo".into(),
            name: "openssl".into(),
            version: "0.1.0".into(),
            direct: true,
            source_file: "Cargo.lock".into(),
        });
        let result =
            scan_vulnerabilities("p", &inventory, &Config::default(), dir.path(), true, false);
        assert!(result.status.available);
        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].remediation.contains("0.2.0"));
    }
}
