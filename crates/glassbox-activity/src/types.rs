use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Summary counts and LLM token accounting for a sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityStats {
    pub processes: usize,
    pub failed: usize,
    pub files_changed: usize,
    pub files_read: usize,
    pub connections: usize,
    pub http_calls: usize,
    pub llm_calls: usize,
    pub input_tokens: i64,
    pub output_tokens: i64,
}

/// One executed process inside the microVM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityProcess {
    pub id: usize,
    /// ID of the parent entry, or -1 for a root process.
    pub parent: isize,
    pub pid: i32,
    pub comm: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    pub start_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_kb: Option<i64>,
}

/// Aggregated file operation recorded by eBPF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityFile {
    pub path: String,
    /// One of: write, create_dir, rename, delete, truncate, read, list.
    pub op: String,
    pub pid: i32,
    pub comm: String,
    pub count: usize,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub bytes: i64,
    pub t_ms: f64,
}

/// Aggregated network socket operation recorded by eBPF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityConnection {
    /// One of: connect, listen, bind.
    pub kind: String,
    pub dest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    pub pid: i32,
    pub comm: String,
    pub count: usize,
    pub t_ms: f64,
}

/// Detected LLM provider metadata and token counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLlm {
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub input_tokens: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub output_tokens: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stream: bool,
}

/// Reconstructed HTTPS/HTTP exchange from AgentSight `sslsniff`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityHttp {
    pub t_ms: f64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub duration_ms: f64,
    pub pid: i32,
    pub comm: String,
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub status: u16,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_body: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub response_body: String,
    pub request_bytes: i64,
    pub response_bytes: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<ActivityLlm>,
}

/// Platform-compatible GlassBox Activity document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Activity {
    pub enabled: bool,
    pub available: bool,
    pub live: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    pub stats: ActivityStats,
    pub processes: Vec<ActivityProcess>,
    pub files: Vec<ActivityFile>,
    pub network: Vec<ActivityConnection>,
    pub http: Vec<ActivityHttp>,
}

impl Activity {
    pub fn empty(enabled: bool, live: bool, message: impl Into<String>) -> Self {
        Self {
            enabled,
            available: false,
            live,
            message: message.into(),
            started_at: String::new(),
            updated_at: String::new(),
            truncated: false,
            stats: ActivityStats::default(),
            processes: Vec::new(),
            files: Vec::new(),
            network: Vec::new(),
            http: Vec::new(),
        }
    }
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}
fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}
