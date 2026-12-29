use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::types::{
    Activity, ActivityConnection, ActivityFile, ActivityHttp, ActivityLlm, ActivityProcess,
    ActivityStats,
};

pub const PROCESS_LOG_FILE: &str = "process.jsonl";
pub const SSLSNIFF_LOG_FILE: &str = "sslsniff.jsonl";

const MAX_STORED_BODY_BYTES: usize = 64 * 1024;
const MAX_EVENTS_PER_KIND: usize = 10_000;

/// Options controlling AgentSight log parsing.
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    pub enabled: bool,
    pub live: bool,
    pub include_noise_paths: bool,
}

#[derive(Debug, Deserialize)]
struct RawProcessEvent {
    #[serde(default)]
    timestamp: u64,
    #[serde(default)]
    event: String,
    #[serde(default)]
    comm: String,
    #[serde(default)]
    pid: i32,
    #[serde(default)]
    ppid: i32,
    #[serde(default)]
    filename: String,
    #[serde(default)]
    full_command: String,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    duration_ms: Option<i64>,
    #[serde(default)]
    vm_hwm_kb: Option<i64>,
    #[serde(default)]
    filepath: String,
    #[serde(default)]
    flags: i32,
    #[serde(default)]
    count: u64,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    extra: String,
    #[serde(default)]
    mono_ns: u64,
    #[serde(default)]
    wall_time_ns: u64,
}

#[derive(Debug, Deserialize)]
struct RawSslEvent {
    #[serde(default)]
    function: String,
    #[serde(default)]
    timestamp_ns: u64,
    #[serde(default)]
    comm: String,
    #[serde(default)]
    pid: i32,
    #[serde(default)]
    tid: i32,
    #[serde(default)]
    is_handshake: bool,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    truncated: bool,
}

/// Parses `process.jsonl` and `sslsniff.jsonl` from `capture_dir`.
pub fn parse_dir(capture_dir: &Path, opts: &ParseOptions) -> std::io::Result<Activity> {
    if !opts.enabled {
        return Ok(Activity::empty(
            false,
            opts.live,
            "capture is disabled for this sandbox",
        ));
    }

    let proc_path = capture_dir.join(PROCESS_LOG_FILE);
    let ssl_path = capture_dir.join(SSLSNIFF_LOG_FILE);

    let proc_file = match File::open(&proc_path) {
        Ok(f) => Some(BufReader::new(f)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let ssl_file = match File::open(&ssl_path) {
        Ok(f) => Some(BufReader::new(f)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    if proc_file.is_none() && ssl_file.is_none() {
        return Ok(Activity::empty(
            true,
            opts.live,
            "no capture logs recorded yet",
        ));
    }

    parse_readers(proc_file, ssl_file, opts)
}

/// Parses `process.jsonl` and `sslsniff.jsonl` from arbitrary buffered readers.
pub fn parse_readers<R1: BufRead, R2: BufRead>(
    proc_reader: Option<R1>,
    ssl_reader: Option<R2>,
    opts: &ParseOptions,
) -> std::io::Result<Activity> {
    let mut proc_events = Vec::new();
    let mut ssl_events = Vec::new();

    let mut clock_sync: Option<(u64, u64)> = None;
    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;

    let mut record_ts = |ts: u64| {
        if ts == 0 {
            return;
        }
        if ts < min_ts {
            min_ts = ts;
        }
        if ts > max_ts {
            max_ts = ts;
        }
    };

    if let Some(reader) = proc_reader {
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if !trimmed.starts_with('{') {
                continue;
            }
            let Ok(ev) = serde_json::from_str::<RawProcessEvent>(trimmed) else {
                continue;
            };
            if ev.event == "CLOCK_SYNC" && ev.mono_ns > 0 && ev.wall_time_ns > 0 {
                if clock_sync.is_none() {
                    clock_sync = Some((ev.mono_ns, ev.wall_time_ns));
                }
                continue;
            }
            if is_internal_tracer_comm(&ev.comm) {
                continue;
            }
            record_ts(ev.timestamp);
            proc_events.push(ev);
        }
    }

    if let Some(reader) = ssl_reader {
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if !trimmed.starts_with('{') {
                continue;
            }
            let Ok(ev) = serde_json::from_str::<RawSslEvent>(trimmed) else {
                continue;
            };
            if ev.is_handshake || is_internal_tracer_comm(&ev.comm) {
                continue;
            }
            record_ts(ev.timestamp_ns);
            ssl_events.push(ev);
        }
    }

    if min_ts == u64::MAX {
        min_ts = 0;
    }

    let rel_ms = |ts: u64| -> f64 {
        if ts <= min_ts {
            0.0
        } else {
            round_ms((ts - min_ts) as f64 / 1e6)
        }
    };

    let mut started_at = String::new();
    let mut updated_at = String::new();
    if let Some((sync_mono, sync_wall)) = clock_sync {
        let start_wall = if min_ts > 0 {
            sync_wall as i128 + (min_ts as i128 - sync_mono as i128)
        } else {
            sync_wall as i128
        };
        let end_wall = if max_ts > 0 {
            sync_wall as i128 + (max_ts as i128 - sync_mono as i128)
        } else {
            start_wall
        };
        started_at = format_unix_ns(start_wall);
        updated_at = format_unix_ns(end_wall);
    }

    let truncated = std::cell::Cell::new(false);
    let mut processes: Vec<ActivityProcess> = Vec::new();
    let mut files: Vec<ActivityFile> = Vec::new();
    let mut network: Vec<ActivityConnection> = Vec::new();

    let mut pid_to_entry: HashMap<i32, usize> = HashMap::new();
    let mut file_idx: HashMap<(String, String, i32), usize> = HashMap::new();
    let mut net_idx: HashMap<(String, String, i32), usize> = HashMap::new();

    let mut add_file =
        |path: String, op: &str, pid: i32, comm: &str, count: usize, bytes: i64, ts: u64| {
            if path.is_empty() || (!opts.include_noise_paths && is_noise_file_path(&path)) {
                return;
            }
            let count = count.max(1);
            let key = (path.clone(), op.to_string(), pid);
            if let Some(&idx) = file_idx.get(&key) {
                files[idx].count += count;
                files[idx].bytes += bytes;
                return;
            }
            if files.len() >= MAX_EVENTS_PER_KIND {
                truncated.set(true);
                return;
            }
            file_idx.insert(key, files.len());
            files.push(ActivityFile {
                path,
                op: op.to_string(),
                pid,
                comm: comm.to_string(),
                count,
                bytes,
                t_ms: rel_ms(ts),
            });
        };

    let mut add_net =
        |kind: &str, dest: String, host: String, pid: i32, comm: &str, count: usize, ts: u64| {
            if dest.is_empty() {
                return;
            }
            let count = count.max(1);
            let key = (kind.to_string(), dest.clone(), pid);
            if let Some(&idx) = net_idx.get(&key) {
                network[idx].count += count;
                if network[idx].host.is_empty() && !host.is_empty() {
                    network[idx].host = host;
                }
                return;
            }
            if network.len() >= MAX_EVENTS_PER_KIND {
                truncated.set(true);
                return;
            }
            net_idx.insert(key, network.len());
            network.push(ActivityConnection {
                kind: kind.to_string(),
                dest,
                host,
                pid,
                comm: comm.to_string(),
                count,
                t_ms: rel_ms(ts),
            });
        };

    for ev in proc_events {
        match ev.event.as_str() {
            "EXEC" => {
                if processes.len() >= MAX_EVENTS_PER_KIND {
                    truncated.set(true);
                    continue;
                }
                let parent = pid_to_entry
                    .get(&ev.ppid)
                    .map(|&id| id as isize)
                    .unwrap_or(-1);
                let cmd = if !ev.full_command.trim().is_empty() {
                    ev.full_command.trim().to_string()
                } else if !ev.filename.is_empty() {
                    ev.filename.clone()
                } else {
                    ev.comm.clone()
                };
                let id = processes.len();
                pid_to_entry.insert(ev.pid, id);
                processes.push(ActivityProcess {
                    id,
                    parent,
                    pid: ev.pid,
                    comm: ev.comm,
                    command: cmd,
                    file: ev.filename,
                    start_ms: rel_ms(ev.timestamp),
                    end_ms: None,
                    exit_code: None,
                    duration_ms: None,
                    peak_kb: None,
                });
            }
            "EXIT" => {
                if let Some(&id) = pid_to_entry.get(&ev.pid) {
                    let p = &mut processes[id];
                    let end = rel_ms(ev.timestamp);
                    p.end_ms = Some(end);
                    p.exit_code = ev.exit_code;
                    p.duration_ms = ev.duration_ms.or_else(|| {
                        let d = (end - p.start_ms).round() as i64;
                        Some(d.max(0))
                    });
                    p.peak_kb = ev.vm_hwm_kb;
                }
            }
            "FILE_OPEN" => {
                let op = classify_open_flags(ev.flags);
                add_file(
                    ev.filepath,
                    op,
                    ev.pid,
                    &ev.comm,
                    ev.count.max(1) as usize,
                    0,
                    ev.timestamp,
                );
            }
            "SUMMARY" => {
                let cnt = ev.count.max(1) as usize;
                match ev.kind.as_str() {
                    "WRITE" => {
                        if ev.detail.starts_with('/') {
                            add_file(
                                ev.detail,
                                "write",
                                ev.pid,
                                &ev.comm,
                                cnt,
                                ev.total_bytes as i64,
                                ev.timestamp,
                            );
                        }
                    }
                    "DIR_CREATE" => add_file(
                        ev.detail,
                        "create_dir",
                        ev.pid,
                        &ev.comm,
                        cnt,
                        0,
                        ev.timestamp,
                    ),
                    "FILE_RENAME" => {
                        let path = if ev.extra.is_empty() {
                            ev.detail
                        } else {
                            format!("{} -> {}", ev.detail, ev.extra)
                        };
                        add_file(path, "rename", ev.pid, &ev.comm, cnt, 0, ev.timestamp);
                    }
                    "FILE_DELETE" => {
                        add_file(ev.detail, "delete", ev.pid, &ev.comm, cnt, 0, ev.timestamp)
                    }
                    "FILE_TRUNCATE" => add_file(
                        ev.detail,
                        "truncate",
                        ev.pid,
                        &ev.comm,
                        cnt,
                        0,
                        ev.timestamp,
                    ),
                    "NET_CONNECT" => add_net(
                        "connect",
                        ev.detail,
                        ev.extra,
                        ev.pid,
                        &ev.comm,
                        cnt,
                        ev.timestamp,
                    ),
                    "NET_LISTEN" => add_net(
                        "listen",
                        ev.detail,
                        ev.extra,
                        ev.pid,
                        &ev.comm,
                        cnt,
                        ev.timestamp,
                    ),
                    "NET_BIND" => add_net(
                        "bind",
                        ev.detail,
                        ev.extra,
                        ev.pid,
                        &ev.comm,
                        cnt,
                        ev.timestamp,
                    ),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let http = parse_ssl_events(ssl_events, &rel_ms);

    let mut stats = ActivityStats {
        processes: processes.len(),
        connections: network.len(),
        http_calls: http.len(),
        ..Default::default()
    };
    for p in &processes {
        if p.exit_code.is_some_and(|c| c != 0) {
            stats.failed += 1;
        }
    }
    for f in &files {
        if f.op == "read" || f.op == "list" {
            stats.files_read += 1;
        } else {
            stats.files_changed += 1;
        }
    }
    for h in &http {
        if let Some(ref llm) = h.llm {
            stats.llm_calls += 1;
            stats.input_tokens += llm.input_tokens;
            stats.output_tokens += llm.output_tokens;
        }
    }

    Ok(Activity {
        enabled: true,
        available: true,
        live: opts.live,
        message: String::new(),
        started_at,
        updated_at,
        truncated: truncated.get(),
        stats,
        processes,
        files,
        network,
        http,
    })
}

fn classify_open_flags(flags: i32) -> &'static str {
    const O_WRONLY: i32 = 0x1;
    const O_RDWR: i32 = 0x2;
    const O_CREAT: i32 = 0x40;
    const O_TRUNC: i32 = 0x200;
    const O_DIRECTORY: i32 = 0x10000;

    if flags & O_DIRECTORY != 0 {
        "list"
    } else if flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC) != 0 {
        "write"
    } else {
        "read"
    }
}

fn is_internal_tracer_comm(comm: &str) -> bool {
    // The toolkit's own processes: tracers, the boot hook and the busybox it runs.
    matches!(comm, "process" | "sslsniff" | "hook" | "busybox" | "agentd")
}

fn is_noise_file_path(path: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/proc/",
        "/sys/",
        "/dev/",
        "/.glassbox/",
        "/.glassbox-capture/",
        "/.msb-boot/",
        "/.msb/",
        "/run/.glassbox/",
        "/lib/",
        "/lib64/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/share/zoneinfo/",
    ];
    PREFIXES.iter().any(|p| path.starts_with(p))
        || matches!(
            path,
            "/etc/ld.so.cache" | "/etc/ld.so.preload" | "/etc/localtime"
        )
}

struct PendingHttp {
    t_ms: f64,
    start_ns: u64,
    last_ns: u64,
    pid: i32,
    comm: String,
    req_buf: String,
    resp_buf: String,
    req_trunc: bool,
    resp_trunc: bool,
}

fn parse_ssl_events(
    mut events: Vec<RawSslEvent>,
    rel_ms: &dyn Fn(u64) -> f64,
) -> Vec<ActivityHttp> {
    if events.is_empty() {
        return Vec::new();
    }
    events.sort_by_key(|e| e.timestamp_ns);

    let mut streams: HashMap<(i32, i32), PendingHttp> = HashMap::new();
    let mut completed: Vec<PendingHttp> = Vec::new();

    for ev in events {
        let Some(data) = ev.data.filter(|d| !d.is_empty()) else {
            continue;
        };
        let key = (ev.pid, ev.tid);
        if ev.function.starts_with("WRITE") {
            let start_new = streams
                .get(&key)
                .is_some_and(|cur| !cur.resp_buf.is_empty() && looks_like_http_request(&data));
            if start_new {
                if let Some(done) = streams.remove(&key) {
                    completed.push(done);
                }
            }
            if let std::collections::hash_map::Entry::Vacant(e) = streams.entry(key) {
                if !looks_like_http_request(&data) {
                    continue;
                }
                e.insert(PendingHttp {
                    t_ms: rel_ms(ev.timestamp_ns),
                    start_ns: ev.timestamp_ns,
                    last_ns: ev.timestamp_ns,
                    pid: ev.pid,
                    comm: ev.comm,
                    req_buf: String::new(),
                    resp_buf: String::new(),
                    req_trunc: false,
                    resp_trunc: false,
                });
            }
            if let Some(cur) = streams.get_mut(&key) {
                cur.last_ns = ev.timestamp_ns;
                cur.req_buf.push_str(&data);
                cur.req_trunc |= ev.truncated;
            }
        } else if ev.function.starts_with("READ") {
            let target_key = if streams.contains_key(&key) {
                Some(key)
            } else {
                streams.keys().find(|(p, _)| *p == ev.pid).copied()
            };
            if let Some(tk) = target_key {
                if let Some(cur) = streams.get_mut(&tk) {
                    cur.last_ns = ev.timestamp_ns;
                    cur.resp_buf.push_str(&data);
                    cur.resp_trunc |= ev.truncated;
                }
            }
        }
    }

    let mut remaining: Vec<PendingHttp> = streams.into_values().collect();
    remaining.sort_by_key(|p| p.start_ns);
    completed.extend(remaining);

    completed
        .into_iter()
        .filter_map(build_activity_http)
        .collect()
}

fn looks_like_http_request(s: &str) -> bool {
    [
        "GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ",
    ]
    .iter()
    .any(|p| s.starts_with(p))
}

fn build_activity_http(ex: PendingHttp) -> Option<ActivityHttp> {
    let (head, req_body_raw) = match ex.req_buf.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (ex.req_buf.as_str(), ""),
    };
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.splitn(3, ' ');
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut req_headers = BTreeMap::new();
    let mut host = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let lv = v.trim().to_string();
            if lk == "host" {
                host = lv.clone();
            }
            req_headers.insert(lk, lv);
        }
    }

    let mut truncated = ex.req_trunc || ex.resp_trunc;
    let (request_body, t1) = truncate_str(req_body_raw, MAX_STORED_BODY_BYTES);
    truncated |= t1;

    let duration_ms = if ex.last_ns > ex.start_ns {
        round_ms((ex.last_ns - ex.start_ns) as f64 / 1e6)
    } else {
        0.0
    };

    let (status, resp_headers_raw, resp_body_decoded) = if !ex.resp_buf.is_empty() {
        parse_http_response(&ex.resp_buf)
    } else {
        (0, BTreeMap::new(), String::new())
    };
    let content_type = resp_headers_raw
        .get("content-type")
        .cloned()
        .unwrap_or_default();
    let llm = detect_llm(
        &host,
        &path,
        req_body_raw,
        &resp_body_decoded,
        &content_type,
    );

    let (response_body, t2) = truncate_str(&resp_body_decoded, MAX_STORED_BODY_BYTES);
    truncated |= t2;

    Some(ActivityHttp {
        t_ms: ex.t_ms,
        duration_ms,
        pid: ex.pid,
        comm: ex.comm,
        method,
        host,
        path,
        status,
        request_headers: redact_headers(req_headers),
        request_body,
        response_headers: redact_headers(resp_headers_raw),
        response_body,
        request_bytes: ex.req_buf.len() as i64,
        response_bytes: ex.resp_buf.len() as i64,
        truncated,
        llm,
    })
}

fn parse_http_response(raw: &str) -> (u16, BTreeMap<String, String>, String) {
    let (head, body) = match raw.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (raw, ""),
    };
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    if !first.starts_with("HTTP/") {
        return (0, BTreeMap::new(), raw.to_string());
    }
    let status = first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let decoded = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(body).unwrap_or_else(|| body.to_string())
    } else {
        body.to_string()
    };
    (status, headers, decoded)
}

fn decode_chunked(mut rest: &str) -> Option<String> {
    let mut out = String::new();
    while !rest.is_empty() {
        let (size_line, after) = rest.split_once("\r\n")?;
        let hex_size = size_line.split(';').next()?.trim();
        let n = usize::from_str_radix(hex_size, 16).ok()?;
        if n == 0 {
            return Some(out);
        }
        if after.len() < n {
            out.push_str(after);
            return Some(out);
        }
        out.push_str(&after[..n]);
        rest = after[n..].strip_prefix("\r\n").unwrap_or(&after[n..]);
    }
    (!out.is_empty()).then_some(out)
}

fn redact_headers(headers: BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .into_iter()
        .map(|(k, v)| {
            let val = match k.as_str() {
                "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "api-key"
                | "x-goog-api-key"
                | "cookie"
                | "set-cookie" => "[REDACTED]".to_string(),
                _ => v,
            };
            (k, val)
        })
        .collect()
}

fn truncate_str(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn detect_llm(
    host: &str,
    path: &str,
    req_body: &str,
    resp_body: &str,
    content_type: &str,
) -> Option<ActivityLlm> {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();

    let provider = if h.contains("anthropic.com") || p.starts_with("/v1/messages") {
        "anthropic"
    } else if h.contains("openai.com")
        || p.contains("/chat/completions")
        || p.starts_with("/v1/responses")
    {
        "openai"
    } else if h.contains("generativelanguage.googleapis.com")
        || p.contains(":generatecontent")
        || p.contains(":streamgeneratecontent")
    {
        "google"
    } else {
        return None;
    };

    let mut llm = ActivityLlm {
        provider: provider.to_string(),
        model: String::new(),
        input_tokens: 0,
        output_tokens: 0,
        stream: content_type
            .to_ascii_lowercase()
            .contains("text/event-stream"),
    };

    if let Ok(req_val) = serde_json::from_str::<serde_json::Value>(req_body) {
        if let Some(m) = req_val.get("model").and_then(|v| v.as_str()) {
            llm.model = m.to_string();
        }
        if req_val.get("stream").and_then(|v| v.as_bool()) == Some(true) {
            llm.stream = true;
        }
    }

    if provider == "google" && llm.model.is_empty() {
        if let Some((_, rest)) = path.split_once("/models/") {
            let model = rest.split([':', '?', '/']).next().unwrap_or("");
            llm.model = model.to_string();
        }
    }

    if !resp_body.is_empty() {
        if llm.stream || resp_body.contains("data:") {
            extract_sse_usage(&mut llm, resp_body);
        } else {
            extract_json_usage(&mut llm, resp_body);
        }
    }

    Some(llm)
}

fn extract_json_usage(llm: &mut ActivityLlm, body: &str) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return;
    };
    apply_usage_object(llm, &val);
}

fn extract_sse_usage(llm: &mut ActivityLlm, body: &str) {
    for line in body.lines() {
        let Some(rest) = line.trim().strip_prefix("data:") else {
            continue;
        };
        let payload = rest.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) {
            apply_usage_object(llm, &val);
        }
    }
}

fn apply_usage_object(llm: &mut ActivityLlm, val: &serde_json::Value) {
    if llm.model.is_empty() {
        if let Some(m) = val.get("model").and_then(|v| v.as_str()) {
            llm.model = m.to_string();
        }
    }
    if let Some(msg) = val.get("message") {
        if llm.model.is_empty() {
            if let Some(m) = msg.get("model").and_then(|v| v.as_str()) {
                llm.model = m.to_string();
            }
        }
        if let Some(u) = msg.get("usage") {
            apply_usage_fields(llm, u);
        }
    }
    if let Some(u) = val.get("usage") {
        apply_usage_fields(llm, u);
    }
    if let Some(u) = val.get("response").and_then(|r| r.get("usage")) {
        apply_usage_fields(llm, u);
    }
    if let Some(u) = val.get("usageMetadata") {
        if let Some(n) = u.get("promptTokenCount").and_then(|v| v.as_i64()) {
            if n > 0 {
                llm.input_tokens = n;
            }
        }
        if let Some(n) = u.get("candidatesTokenCount").and_then(|v| v.as_i64()) {
            if n > 0 {
                llm.output_tokens = n;
            }
        }
    }
}

fn apply_usage_fields(llm: &mut ActivityLlm, u: &serde_json::Value) {
    if let Some(n) = u
        .get("input_tokens")
        .or_else(|| u.get("prompt_tokens"))
        .and_then(|v| v.as_i64())
    {
        if n > 0 {
            llm.input_tokens = n;
        }
    }
    if let Some(n) = u
        .get("output_tokens")
        .or_else(|| u.get("completion_tokens"))
        .and_then(|v| v.as_i64())
    {
        if n > 0 {
            llm.output_tokens = n;
        }
    }
}

fn format_unix_ns(ns: i128) -> String {
    let secs = (ns / 1_000_000_000) as i64;
    let nanos = (ns % 1_000_000_000).unsigned_abs() as u32;
    DateTime::<Utc>::from_timestamp(secs, nanos)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
        .unwrap_or_default()
}

fn round_ms(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parses_process_and_anthropic_sse_activity() {
        let proc_log = [
            r#"{"timestamp":1000000000,"event":"CLOCK_SYNC","phase":"start","mono_ns":1000000000,"wall_time_ns":1798550000000000000}"#,
            r#"{"timestamp":1005000000,"event":"EXEC","comm":"python3","pid":101,"ppid":1,"filename":"/usr/bin/python3","full_command":"python3 agent.py"}"#,
            r#"{"timestamp":1010000000,"event":"FILE_OPEN","comm":"python3","pid":101,"count":1,"filepath":"/workspace/agent.py","flags":0}"#,
            r#"{"timestamp":1015000000,"event":"FILE_OPEN","comm":"python3","pid":101,"count":2,"filepath":"/workspace/out.txt","flags":577}"#,
            r#"{"timestamp":1020000000,"event":"EXEC","comm":"git","pid":102,"ppid":101,"filename":"/usr/bin/git","full_command":"git status"}"#,
            r#"{"timestamp":1035000000,"event":"EXIT","comm":"git","pid":102,"ppid":101,"exit_code":0,"duration_ms":15,"vm_hwm_kb":4096}"#,
            r#"{"timestamp":1040000000,"event":"SUMMARY","comm":"python3","pid":101,"type":"NET_CONNECT","detail":"160.79.104.10:443","count":1}"#,
            r#"{"timestamp":1200000000,"event":"EXIT","comm":"python3","pid":101,"ppid":1,"exit_code":0,"duration_ms":195,"vm_hwm_kb":32768}"#,
        ]
        .join("\n");

        let req = "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: sk-secret\r\nContent-Type: application/json\r\n\r\n{\"model\":\"claude-sonnet-4-6\",\"stream\":true}";
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":420,\"output_tokens\":1}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":85}}\n\n";

        let ssl_log = format!(
            "{}\n{}\n",
            serde_json::json!({"function":"WRITE/SEND","timestamp_ns":1060000000u64,"comm":"python3","pid":101,"tid":101,"is_handshake":false,"data":req,"truncated":false}),
            serde_json::json!({"function":"READ/RECV","timestamp_ns":1160000000u64,"comm":"python3","pid":101,"tid":101,"is_handshake":false,"data":resp,"truncated":false}),
        );

        let act = parse_readers(
            Some(Cursor::new(proc_log)),
            Some(Cursor::new(ssl_log)),
            &ParseOptions {
                enabled: true,
                live: false,
                include_noise_paths: false,
            },
        )
        .unwrap();

        assert_eq!(act.stats.processes, 2);
        assert_eq!(act.processes[1].parent, 0);
        assert_eq!(act.processes[0].peak_kb, Some(32768));
        assert_eq!(act.stats.files_read, 1);
        assert_eq!(act.stats.files_changed, 1);
        assert_eq!(act.stats.connections, 1);
        assert_eq!(act.stats.http_calls, 1);
        assert_eq!(act.stats.llm_calls, 1);
        assert_eq!(act.stats.input_tokens, 420);
        assert_eq!(act.stats.output_tokens, 85);
        assert_eq!(
            act.http[0]
                .request_headers
                .get("x-api-key")
                .map(String::as_str),
            Some("[REDACTED]")
        );
    }
}
