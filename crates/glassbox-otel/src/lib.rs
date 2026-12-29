//! Converts GlassBox [`Activity`] records to OpenTelemetry OTLP/JSON traces and
//! exports them to files or OTLP/HTTP endpoints (`/v1/traces`).

use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use glassbox_activity::Activity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors returned during OTLP trace export.
#[derive(Debug, Error)]
pub enum OtelError {
    #[error("empty OTLP endpoint")]
    EmptyEndpoint,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("OTLP endpoint {endpoint} returned HTTP {status}: {body}")]
    RemoteStatus {
        endpoint: String,
        status: u16,
        body: String,
    },
}

/// Sandbox metadata attached to OTLP resource and root span attributes.
#[derive(Debug, Clone, Default)]
pub struct Metadata {
    pub sandbox_id: String,
    pub sandbox_name: String,
    pub image: String,
    pub service_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportTraceServiceRequest {
    pub resource_spans: Vec<ResourceSpans>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceSpans {
    pub resource: Resource,
    pub scope_spans: Vec<ScopeSpans>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resource {
    pub attributes: Vec<KeyValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeSpans {
    pub scope: InstrumentationScope,
    pub spans: Vec<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstrumentationScope {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Span {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_span_id: String,
    pub name: String,
    pub kind: u8,
    pub start_time_unix_nano: String,
    pub end_time_unix_nano: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<KeyValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub time_unix_nano: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<KeyValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub code: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyValue {
    pub key: String,
    pub value: AnyValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub int_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bool_value: Option<bool>,
}

fn str_attr(k: &str, v: impl Into<String>) -> KeyValue {
    KeyValue {
        key: k.to_string(),
        value: AnyValue {
            string_value: Some(v.into()),
            int_value: None,
            bool_value: None,
        },
    }
}

fn int_attr(k: &str, v: i64) -> KeyValue {
    KeyValue {
        key: k.to_string(),
        value: AnyValue {
            string_value: None,
            int_value: Some(v.to_string()),
            bool_value: None,
        },
    }
}

fn bool_attr(k: &str, v: bool) -> KeyValue {
    KeyValue {
        key: k.to_string(),
        value: AnyValue {
            string_value: None,
            int_value: None,
            bool_value: Some(v),
        },
    }
}

/// Converts a GlassBox [`Activity`] into an OTLP [`ExportTraceServiceRequest`].
pub fn convert(act: &Activity, meta: &Metadata) -> ExportTraceServiceRequest {
    let service_name = if meta.service_name.is_empty() {
        "glassbox".to_string()
    } else {
        meta.service_name.clone()
    };

    let base_ns: i64 = DateTime::parse_from_rfc3339(&act.started_at)
        .ok()
        .and_then(|dt| dt.with_timezone(&Utc).timestamp_nanos_opt())
        .or_else(|| Utc::now().timestamp_nanos_opt())
        .unwrap_or(0);

    let seed = if meta.sandbox_id.is_empty() {
        format!("glassbox-{base_ns}")
    } else {
        meta.sandbox_id.clone()
    };
    let trace_id = derive_hex_id(&format!("{seed}:trace"), 16);
    let root_span_id = derive_hex_id(&format!("{seed}:root"), 8);

    let mut max_rel_ms = 1.0f64;
    for p in &act.processes {
        max_rel_ms = max_rel_ms.max(p.start_ms);
        if let Some(end) = p.end_ms {
            max_rel_ms = max_rel_ms.max(end);
        }
    }
    for f in &act.files {
        max_rel_ms = max_rel_ms.max(f.t_ms);
    }
    for c in &act.network {
        max_rel_ms = max_rel_ms.max(c.t_ms);
    }
    for h in &act.http {
        max_rel_ms = max_rel_ms.max(h.t_ms + h.duration_ms);
    }

    let mut root_attrs = vec![
        str_attr("glassbox.sandbox.id", &meta.sandbox_id),
        int_attr("glassbox.stats.processes", act.stats.processes as i64),
        int_attr(
            "glassbox.stats.files_changed",
            act.stats.files_changed as i64,
        ),
        int_attr("glassbox.stats.http_calls", act.stats.http_calls as i64),
        int_attr("glassbox.stats.llm_calls", act.stats.llm_calls as i64),
        int_attr("gen_ai.usage.input_tokens", act.stats.input_tokens),
        int_attr("gen_ai.usage.output_tokens", act.stats.output_tokens),
    ];
    if !meta.sandbox_name.is_empty() {
        root_attrs.push(str_attr("glassbox.sandbox.name", &meta.sandbox_name));
    }
    if !meta.image.is_empty() {
        root_attrs.push(str_attr("glassbox.sandbox.image", &meta.image));
    }

    let mut spans = vec![Span {
        trace_id: trace_id.clone(),
        span_id: root_span_id.clone(),
        parent_span_id: String::new(),
        name: "glassbox.sandbox".to_string(),
        kind: 1,
        start_time_unix_nano: base_ns.to_string(),
        end_time_unix_nano: (base_ns + ms_to_ns(max_rel_ms)).to_string(),
        attributes: root_attrs,
        events: Vec::new(),
        status: Some(Status {
            code: 1,
            message: String::new(),
        }),
    }];

    let mut proc_span_by_id: HashMap<usize, String> = HashMap::new();
    let mut proc_span_by_pid: HashMap<i32, String> = HashMap::new();
    let mut proc_idx_by_pid: HashMap<i32, usize> = HashMap::new();

    for p in &act.processes {
        let sid = derive_hex_id(&format!("{seed}:proc:{}:{}", p.id, p.pid), 8);
        proc_span_by_id.insert(p.id, sid.clone());
        proc_span_by_pid.insert(p.pid, sid);
    }

    for p in &act.processes {
        let parent_span = if p.parent >= 0 {
            proc_span_by_id
                .get(&(p.parent as usize))
                .cloned()
                .unwrap_or_else(|| root_span_id.clone())
        } else {
            root_span_id.clone()
        };
        let start_ns = base_ns + ms_to_ns(p.start_ms);
        let end_ms = p
            .end_ms
            .filter(|&e| e >= p.start_ms)
            .or_else(|| {
                p.duration_ms
                    .filter(|&d| d >= 0)
                    .map(|d| p.start_ms + d as f64)
            })
            .unwrap_or(max_rel_ms);
        let end_ns = (base_ns + ms_to_ns(end_ms)).max(start_ns);

        let mut attrs = vec![
            int_attr("process.pid", p.pid as i64),
            str_attr("process.executable.name", &p.comm),
            str_attr("process.command_line", &p.command),
        ];
        if !p.file.is_empty() {
            attrs.push(str_attr("process.executable.path", &p.file));
        }
        let mut status = Status {
            code: 1,
            message: String::new(),
        };
        if let Some(code) = p.exit_code {
            attrs.push(int_attr("process.exit_code", code as i64));
            if code != 0 {
                status = Status {
                    code: 2,
                    message: format!("exited with code {code}"),
                };
            }
        }
        if let Some(kb) = p.peak_kb {
            attrs.push(int_attr("process.memory.peak_kb", kb));
        }

        let name = if p.comm.is_empty() {
            "exec".to_string()
        } else {
            format!("exec {}", p.comm)
        };
        proc_idx_by_pid.insert(p.pid, spans.len());
        spans.push(Span {
            trace_id: trace_id.clone(),
            span_id: proc_span_by_id[&p.id].clone(),
            parent_span_id: parent_span,
            name,
            kind: 1,
            start_time_unix_nano: start_ns.to_string(),
            end_time_unix_nano: end_ns.to_string(),
            attributes: attrs,
            events: Vec::new(),
            status: Some(status),
        });
    }

    for f in &act.files {
        let mut attrs = vec![
            str_attr("file.path", &f.path),
            str_attr("file.op", &f.op),
            int_attr("file.count", f.count as i64),
        ];
        if f.bytes > 0 {
            attrs.push(int_attr("file.bytes", f.bytes));
        }
        let idx = proc_idx_by_pid.get(&f.pid).copied().unwrap_or(0);
        spans[idx].events.push(Event {
            time_unix_nano: (base_ns + ms_to_ns(f.t_ms)).to_string(),
            name: format!("file.{}", f.op),
            attributes: attrs,
        });
    }

    for c in &act.network {
        let mut attrs = vec![
            str_attr("network.peer.address", &c.dest),
            int_attr("network.count", c.count as i64),
        ];
        if !c.host.is_empty() {
            attrs.push(str_attr("server.address", &c.host));
        }
        let idx = proc_idx_by_pid.get(&c.pid).copied().unwrap_or(0);
        spans[idx].events.push(Event {
            time_unix_nano: (base_ns + ms_to_ns(c.t_ms)).to_string(),
            name: format!("net.{}", c.kind),
            attributes: attrs,
        });
    }

    for (i, h) in act.http.iter().enumerate() {
        let parent_span = proc_span_by_pid
            .get(&h.pid)
            .cloned()
            .unwrap_or_else(|| root_span_id.clone());
        let start_ns = base_ns + ms_to_ns(h.t_ms);
        let end_ns = (start_ns + ms_to_ns(h.duration_ms)).max(start_ns);

        let mut attrs = vec![
            str_attr("http.request.method", &h.method),
            str_attr("server.address", &h.host),
            str_attr("url.path", &h.path),
            int_attr("http.request.body.size", h.request_bytes),
            int_attr("http.response.body.size", h.response_bytes),
        ];
        if h.status > 0 {
            attrs.push(int_attr("http.response.status_code", h.status as i64));
        }

        let name = if let Some(ref llm) = h.llm {
            attrs.push(str_attr("gen_ai.system", &llm.provider));
            attrs.push(str_attr("gen_ai.request.model", &llm.model));
            attrs.push(int_attr("gen_ai.usage.input_tokens", llm.input_tokens));
            attrs.push(int_attr("gen_ai.usage.output_tokens", llm.output_tokens));
            attrs.push(bool_attr("gen_ai.stream", llm.stream));
            format!("llm.{} {}", llm.provider, llm.model)
                .trim()
                .to_string()
        } else {
            format!("HTTP {} {}", h.method, h.host)
        };

        let status = if h.status >= 400 {
            Status {
                code: 2,
                message: format!("HTTP {}", h.status),
            }
        } else {
            Status {
                code: 1,
                message: String::new(),
            }
        };

        spans.push(Span {
            trace_id: trace_id.clone(),
            span_id: derive_hex_id(&format!("{seed}:http:{i}"), 8),
            parent_span_id: parent_span,
            name,
            kind: 3, // CLIENT
            start_time_unix_nano: start_ns.to_string(),
            end_time_unix_nano: end_ns.to_string(),
            attributes: attrs,
            events: Vec::new(),
            status: Some(status),
        });
    }

    let mut res_attrs = vec![str_attr("service.name", service_name)];
    if !meta.sandbox_id.is_empty() {
        res_attrs.push(str_attr("sandbox.id", &meta.sandbox_id));
    }
    if !meta.image.is_empty() {
        res_attrs.push(str_attr("container.image.name", &meta.image));
    }

    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Resource {
                attributes: res_attrs,
            },
            scope_spans: vec![ScopeSpans {
                scope: InstrumentationScope {
                    name: "github.com/bytehooks/glassbox".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                },
                spans,
            }],
        }],
    }
}

/// Writes the OTLP/JSON trace payload to `path`.
pub fn write_file(path: &Path, act: &Activity, meta: &Metadata) -> Result<(), OtelError> {
    let payload = convert(act, meta);
    let mut json = serde_json::to_string_pretty(&payload)?;
    json.push('\n');
    std::fs::write(path, json)?;
    Ok(())
}

/// Sends the OTLP/JSON trace payload via HTTP POST to `<endpoint>/v1/traces`.
pub async fn send_http(
    endpoint: &str,
    act: &Activity,
    meta: &Metadata,
    headers: &HashMap<String, String>,
) -> Result<(), OtelError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(OtelError::EmptyEndpoint);
    }
    let target = if trimmed.ends_with("/v1/traces") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/traces")
    };

    let payload = convert(act, meta);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let mut req = client.post(&target).json(&payload);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(OtelError::RemoteStatus {
            endpoint: target,
            status: status.as_u16(),
            body,
        });
    }
    Ok(())
}

fn derive_hex_id(seed: &str, nbytes: usize) -> String {
    let sum = Sha256::digest(seed.as_bytes());
    hex::encode(&sum[..nbytes])
}

fn ms_to_ns(ms: f64) -> i64 {
    (ms * 1e6) as i64
}

#[cfg(test)]
mod tests {
    use glassbox_activity::{
        ActivityFile, ActivityHttp, ActivityLlm, ActivityProcess, ActivityStats,
    };

    use super::*;

    #[test]
    fn converts_activity_to_otlp_spans() {
        let act = Activity {
            enabled: true,
            available: true,
            live: false,
            message: String::new(),
            started_at: "2026-12-29T13:13:20Z".into(),
            updated_at: String::new(),
            truncated: false,
            stats: ActivityStats {
                processes: 1,
                http_calls: 1,
                llm_calls: 1,
                input_tokens: 300,
                output_tokens: 50,
                ..Default::default()
            },
            processes: vec![ActivityProcess {
                id: 0,
                parent: -1,
                pid: 42,
                comm: "python3".into(),
                command: "python3 agent.py".into(),
                file: "/usr/bin/python3".into(),
                start_ms: 5.0,
                end_ms: Some(120.0),
                exit_code: Some(0),
                duration_ms: Some(115),
                peak_kb: None,
            }],
            files: vec![ActivityFile {
                path: "/workspace/result.txt".into(),
                op: "write".into(),
                pid: 42,
                comm: "python3".into(),
                count: 1,
                bytes: 64,
                t_ms: 30.0,
            }],
            network: vec![],
            http: vec![ActivityHttp {
                t_ms: 40.0,
                duration_ms: 50.0,
                pid: 42,
                comm: "python3".into(),
                method: "POST".into(),
                host: "api.anthropic.com".into(),
                path: "/v1/messages".into(),
                status: 200,
                request_headers: Default::default(),
                request_body: String::new(),
                response_headers: Default::default(),
                response_body: String::new(),
                request_bytes: 120,
                response_bytes: 240,
                truncated: false,
                llm: Some(ActivityLlm {
                    provider: "anthropic".into(),
                    model: "claude-sonnet-4-6".into(),
                    input_tokens: 300,
                    output_tokens: 50,
                    stream: false,
                }),
            }],
        };

        let meta = Metadata {
            sandbox_id: "sbx_123".into(),
            sandbox_name: "demo".into(),
            image: "python:3.12-slim".into(),
            service_name: String::new(),
        };
        let req = convert(&act, &meta);
        let spans = &req.resource_spans[0].scope_spans[0].spans;
        assert_eq!(spans.len(), 3);
        assert_eq!(spans[1].events.len(), 1);
        assert_eq!(spans[1].events[0].name, "file.write");
        assert!(spans[2].name.starts_with("llm.anthropic"));
    }
}
