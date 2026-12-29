//! Filesystem policies (read-only and hidden guest paths) for GlassBox microVMs.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when validating a [`FilePolicy`].
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("{field}: empty path")]
    EmptyPath { field: &'static str },
    #[error("{field}: path {path:?} contains invalid control characters")]
    ControlChars { field: &'static str, path: String },
    #[error("{field}: path {path:?} must be absolute")]
    NotAbsolute { field: &'static str, path: String },
    #[error("{field}: path {path:?} must not contain '..'")]
    ParentTraversal { field: &'static str, path: String },
    #[error("{field}: cannot target root '/'")]
    RootPath { field: &'static str },
    #[error("{field}: {path:?} is reserved for GlassBox's own guest mounts")]
    Reserved { field: &'static str, path: String },
}

/// Guest paths GlassBox mounts itself (the boot dir and the capture dir): no policy may
/// hide them or change how they are mounted.
pub const RESERVED_PATHS: [&str; 2] = ["/.msb-boot", "/.glassbox-capture"];

/// Guest filesystem policy matching the GlassBox API wire schema.
///
/// - `read_only`: absolute guest paths bind-remounted read-only before workload startup.
/// - `hidden`: absolute guest paths removed from the rootfs before boot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden: Vec<String>,
}

impl FilePolicy {
    /// Returns `true` when neither read-only nor hidden paths are configured.
    pub fn is_empty(&self) -> bool {
        self.read_only.is_empty() && self.hidden.is_empty()
    }

    /// Validates, cleans, and deduplicates all configured paths.
    pub fn normalize(&self) -> Result<Option<Self>, PolicyError> {
        if self.is_empty() {
            return Ok(None);
        }
        let read_only = normalize_paths("read_only", &self.read_only)?;
        let hidden = normalize_paths("hidden", &self.hidden)?;
        Ok(Some(Self { read_only, hidden }))
    }

    /// Validates all configured paths.
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.normalize().map(|_| ())
    }
}

fn normalize_paths(field: &'static str, paths: &[String]) -> Result<Vec<String>, PolicyError> {
    let mut out = Vec::with_capacity(paths.len());
    let mut seen = HashSet::with_capacity(paths.len());

    for raw in paths {
        if raw.is_empty() {
            return Err(PolicyError::EmptyPath { field });
        }
        if raw.contains(['\0', '\r', '\n']) {
            return Err(PolicyError::ControlChars {
                field,
                path: raw.clone(),
            });
        }
        if !raw.starts_with('/') {
            return Err(PolicyError::NotAbsolute {
                field,
                path: raw.clone(),
            });
        }
        let mut parts = Vec::new();
        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(PolicyError::ParentTraversal {
                    field,
                    path: raw.clone(),
                });
            }
            parts.push(seg);
        }
        if parts.is_empty() {
            return Err(PolicyError::RootPath { field });
        }
        let cleaned = format!("/{}", parts.join("/"));
        if RESERVED_PATHS
            .iter()
            .any(|r| cleaned == *r || cleaned.starts_with(&format!("{r}/")))
        {
            return Err(PolicyError::Reserved {
                field,
                path: cleaned,
            });
        }
        if seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_deduplicates() {
        let p = FilePolicy {
            read_only: vec!["/etc/".into(), "/usr/local//bin".into(), "/etc".into()],
            hidden: vec!["/root/.ssh".into(), "/var/secrets/".into()],
        };
        let norm = p.normalize().unwrap().unwrap();
        assert_eq!(norm.read_only, vec!["/etc", "/usr/local/bin"]);
        assert_eq!(norm.hidden, vec!["/root/.ssh", "/var/secrets"]);
    }

    #[test]
    fn rejects_unsafe_paths() {
        for bad in [
            "relative/path",
            "/",
            "/etc/../root",
            "/tmp/a\nb",
            "",
            "/.msb-boot",
            "/.glassbox-capture/x",
        ] {
            let p = FilePolicy {
                read_only: vec![],
                hidden: vec![bad.into()],
            };
            assert!(p.validate().is_err(), "expected error for {bad:?}");
        }
    }
}
