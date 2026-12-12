//! Fingerprint baselines (suppression lists).

use std::collections::HashSet;
use std::path::Path;

use trics_core::errors::{TricsError, TricsResult};

pub fn load(path: &Path) -> TricsResult<HashSet<String>> {
    if !path.exists() {
        return Ok(HashSet::new());
    }
    let text = std::fs::read_to_string(path)?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| TricsError::Serialization(format!("{}: {error}", path.display())))?;
    let mut fingerprints = HashSet::new();
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(value) = item.as_str() {
                    fingerprints.insert(value.to_string());
                } else if let Some(value) = item.get("fingerprint").and_then(|v| v.as_str()) {
                    fingerprints.insert(value.to_string());
                }
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(items) = map.get("fingerprints").and_then(|value| value.as_array()) {
                for item in items {
                    if let Some(value) = item.as_str() {
                        fingerprints.insert(value.to_string());
                    }
                }
            }
            if let Some(items) = map.get("findings").and_then(|value| value.as_array()) {
                for item in items {
                    if let Some(value) = item.get("fingerprint").and_then(|v| v.as_str()) {
                        fingerprints.insert(value.to_string());
                    }
                }
            }
        }
        _ => {}
    }
    Ok(fingerprints)
}

pub fn write(path: &Path, fingerprints: &[String]) -> TricsResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let value = serde_json::json!({
        "version": 1,
        "fingerprints": fingerprints,
    });
    let text = serde_json::to_string_pretty(&value)?;
    std::fs::write(path, text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_all_supported_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        std::fs::write(&path, r#"{"fingerprints":["abc","def"]}"#).unwrap();
        let set = load(&path).unwrap();
        assert!(set.contains("abc"));
        assert_eq!(set.len(), 2);
        std::fs::write(&path, r#"["x","y"]"#).unwrap();
        assert_eq!(load(&path).unwrap().len(), 2);
    }
}
