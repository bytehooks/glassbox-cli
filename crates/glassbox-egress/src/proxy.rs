use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::{lookup_host, TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Notify;

use crate::policy::{
    normalize_host, BlockedConnection, EgressError, IpVerdict, Matcher, NetworkPolicy,
};
use crate::sniff::{sniff_host, SNIFF_MAX};

const DEFAULT_MAX_BLOCKED: usize = 2000;
/// Time a client gets to send its request head, and its first bytes when sniffed.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const SNIFF_TIMEOUT: Duration = Duration::from_secs(3);
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_PLAIN_BODY: usize = 16 * 1024 * 1024;
/// How long a lookup used to bind a host name to the dialled IP is reused.
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

/// Options for configuring a per-sandbox [`Proxy`].
#[derive(Debug, Clone)]
pub struct ProxyOptions {
    pub policy: NetworkPolicy,
    pub blocked_path: Option<PathBuf>,
    pub max_blocked: usize,
    /// Optional upstream override address used in hermetic tests.
    pub test_upstream_override: Option<SocketAddr>,
    /// Optional resolved IP override used in hermetic tests.
    pub test_resolved_ip_override: Option<IpAddr>,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        Self {
            policy: NetworkPolicy::default(),
            blocked_path: None,
            max_blocked: DEFAULT_MAX_BLOCKED,
            test_upstream_override: None,
            test_resolved_ip_override: None,
        }
    }
}

struct ProxyInner {
    matcher: RwLock<Arc<Matcher>>,
    blocked: RwLock<VecDeque<BlockedConnection>>,
    blocked_file: std::sync::Mutex<Option<File>>,
    max_blocked: usize,
    shutdown: Notify,
    dns: std::sync::Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    test_upstream_override: Option<SocketAddr>,
    test_resolved_ip_override: Option<IpAddr>,
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

impl ProxyInner {
    /// Whether `host` resolves to `ip` (cached; looked up again once on a miss, as CDNs
    /// rotate addresses).
    async fn resolves(&self, host: &str, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        if let Some(o) = self.test_resolved_ip_override {
            return unmap(o) == ip;
        }
        for attempt in 0..2 {
            let cached = self.dns.lock().unwrap().get(host).cloned();
            let ips = match cached {
                Some((at, ips)) if attempt == 0 && at.elapsed() < DNS_CACHE_TTL => ips,
                _ => {
                    let lookup = tokio::time::timeout(
                        Duration::from_secs(3),
                        lookup_host((format!("{host}."), 0)),
                    )
                    .await;
                    let Ok(Ok(addrs)) = lookup else {
                        return false;
                    };
                    let ips: Vec<IpAddr> = addrs.map(|a| unmap(a.ip())).collect();
                    let mut dns = self.dns.lock().unwrap();
                    if dns.len() > 4096 {
                        dns.clear();
                    }
                    dns.insert(host.to_string(), (Instant::now(), ips.clone()));
                    ips
                }
            };
            if ips.contains(&ip) {
                return true;
            }
        }
        false
    }

    /// Decides a connection by the host name it asked for.
    async fn decide_host(&self, host: &str, ip: IpAddr) -> Result<(), String> {
        let must_resolve = self.matcher().by_host(host)?;
        if must_resolve && !self.resolves(&normalize_host(host), ip).await {
            return Err("host does not resolve to the dialled address".into());
        }
        Ok(())
    }

    fn matcher(&self) -> Arc<Matcher> {
        self.matcher.read().unwrap().clone()
    }

    fn policy(&self) -> NetworkPolicy {
        self.matcher().policy().clone()
    }

    fn update_policy(&self, next: &NetworkPolicy) -> Result<NetworkPolicy, EgressError> {
        let compiled = Arc::new(Matcher::compile(next)?);
        let out = compiled.policy().clone();
        *self.matcher.write().unwrap() = compiled;
        Ok(out)
    }

    fn blocked(&self) -> Vec<BlockedConnection> {
        self.blocked.read().unwrap().iter().cloned().collect()
    }

    fn record_blocked(&self, host: &str, ip: &str, port: u16, reason: &str) {
        let ev = BlockedConnection {
            t: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            ip: ip.to_string(),
            port,
            host: host.to_string(),
            reason: reason.to_string(),
        };
        {
            let mut ring = self.blocked.write().unwrap();
            if ring.len() >= self.max_blocked {
                ring.pop_front();
            }
            ring.push_back(ev.clone());
        }
        if let Some(ref mut file) = *self.blocked_file.lock().unwrap() {
            if let Ok(line) = serde_json::to_string(&ev) {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
        }
    }
}

/// Async Tokio HTTP & HTTP CONNECT egress proxy.
#[derive(Clone)]
pub struct Proxy {
    inner: Arc<ProxyInner>,
}

/// Running proxy handle returned by [`Proxy::start`].
pub struct ProxyHandle {
    pub addr: SocketAddr,
    inner: Arc<ProxyInner>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ProxyHandle {
    pub fn policy(&self) -> NetworkPolicy {
        self.inner.policy()
    }

    pub fn update_policy(&self, next: &NetworkPolicy) -> Result<NetworkPolicy, EgressError> {
        self.inner.update_policy(next)
    }

    pub fn blocked(&self) -> Vec<BlockedConnection> {
        self.inner.blocked()
    }

    pub async fn wait(&self) {
        self.inner.shutdown.notified().await;
    }

    pub fn shutdown(&self) {
        self.inner.shutdown.notify_waiters();
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Proxy {
    pub fn new(opts: ProxyOptions) -> Result<Self, EgressError> {
        let compiled = Arc::new(Matcher::compile(&opts.policy)?);
        let max_blocked = if opts.max_blocked == 0 {
            DEFAULT_MAX_BLOCKED
        } else {
            opts.max_blocked
        };

        let mut initial = VecDeque::new();
        let mut file_handle = None;
        if let Some(ref path) = opts.blocked_path {
            if let Ok(existing) = read_blocked_file(path) {
                for ev in existing {
                    if initial.len() >= max_blocked {
                        initial.pop_front();
                    }
                    initial.push_back(ev);
                }
            }
            let f = OpenOptions::new().create(true).append(true).open(path)?;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            file_handle = Some(f);
        }

        Ok(Self {
            inner: Arc::new(ProxyInner {
                matcher: RwLock::new(compiled),
                blocked: RwLock::new(initial),
                blocked_file: std::sync::Mutex::new(file_handle),
                max_blocked,
                shutdown: Notify::new(),
                dns: std::sync::Mutex::new(HashMap::new()),
                test_upstream_override: opts.test_upstream_override,
                test_resolved_ip_override: opts.test_resolved_ip_override,
            }),
        })
    }

    /// Starts listening on `listen_addr` (e.g. `"127.0.0.1:0"`) and optionally exposes
    /// a `0600` Unix control socket at `control_sock`.
    pub async fn start(
        self,
        listen_addr: &str,
        control_sock: Option<&Path>,
    ) -> Result<ProxyHandle, EgressError> {
        let listener = TcpListener::bind(listen_addr).await?;
        let addr = listener.local_addr()?;

        let mut tasks = Vec::new();
        let proxy_inner = self.inner.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let inner = proxy_inner.clone();
                tokio::spawn(async move {
                    let _ = handle_client(stream, inner).await;
                });
            }
        }));

        if let Some(sock_path) = control_sock {
            let _ = std::fs::remove_file(sock_path);
            let uln = UnixListener::bind(sock_path)?;
            std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
            let ctrl_inner = self.inner.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = uln.accept().await else {
                        break;
                    };
                    let inner = ctrl_inner.clone();
                    tokio::spawn(async move {
                        let _ = handle_control_conn(stream, inner).await;
                    });
                }
            }));
        }

        Ok(ProxyHandle {
            addr,
            inner: self.inner,
            tasks,
        })
    }
}

/// Reads one CRLF-terminated line, refusing to grow past `budget` bytes in total.
async fn read_line_capped(
    reader: &mut AsyncBufReader<TcpStream>,
    budget: &mut usize,
) -> std::io::Result<String> {
    let mut line = Vec::new();
    let n = (&mut *reader)
        .take(*budget as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if n > *budget {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request head too large",
        ));
    }
    *budget -= n;
    Ok(String::from_utf8_lossy(&line).into_owned())
}

struct RequestHead {
    req_line: String,
    headers: Vec<(String, String)>,
}

async fn read_head(reader: &mut AsyncBufReader<TcpStream>) -> std::io::Result<Option<RequestHead>> {
    let mut budget = MAX_HEAD_BYTES;
    let req_line = read_line_capped(reader, &mut budget).await?;
    if req_line.is_empty() {
        return Ok(None);
    }
    let mut headers = Vec::new();
    loop {
        let line = read_line_capped(reader, &mut budget).await?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        let hline = line.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = hline.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(Some(RequestHead { req_line, headers }))
}

async fn handle_client(stream: TcpStream, inner: Arc<ProxyInner>) -> std::io::Result<()> {
    let mut reader = AsyncBufReader::new(stream);
    let head = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut reader)).await {
        Ok(Ok(Some(h))) => h,
        _ => return Ok(()),
    };
    let trimmed = head.req_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.splitn(3, ' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let headers = head.headers;
    let mut host_header = String::new();
    let mut content_length: usize = 0;
    let mut chunked = false;
    for (k, v) in &headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host" {
            host_header = v.clone();
        } else if kl == "content-length" {
            content_length = v.parse().unwrap_or(0);
        } else if kl == "transfer-encoding" {
            chunked = true;
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port_default(target, 443) else {
            send_http_error(reader.get_mut(), 400, "invalid CONNECT target").await?;
            return Ok(());
        };
        // msb always asks for an IP: the name the client wants decides hostname rules.
        if let Ok(ip) = IpAddr::from_str(&normalize_host(&host)) {
            return connect_by_ip(reader, inner, ip, port).await;
        }
        let matcher = inner.matcher();
        if let Err(reason) = matcher.evaluate_host(&host) {
            inner.record_blocked(&host, host_if_ip(&host), port, &reason);
            send_http_error(reader.get_mut(), 403, &format!("egress blocked: {reason}")).await?;
            return Ok(());
        }
        let mut upstream = match safe_dial(&inner, &matcher, &host, port).await {
            Ok(conn) => conn,
            Err(DialError::Blocked { ip, reason }) => {
                inner.record_blocked(&host, &ip, port, &reason);
                send_http_error(reader.get_mut(), 403, &format!("egress blocked: {reason}"))
                    .await?;
                return Ok(());
            }
            Err(DialError::Io(e)) => {
                send_http_error(reader.get_mut(), 502, &format!("upstream dial failed: {e}"))
                    .await?;
                return Ok(());
            }
        };

        let mut client = reader.into_inner();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP proxy request: target must be http://host[:port]/path
    let Some(rest) = target.strip_prefix("http://") else {
        send_http_error(reader.get_mut(), 400, "proxy requires absolute http:// URL").await?;
        return Ok(());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let Some((url_host, port)) = split_host_port_default(authority, 80) else {
        send_http_error(reader.get_mut(), 400, "invalid URL authority").await?;
        return Ok(());
    };

    if !host_header.is_empty() {
        let hdr_host = split_host_port_default(&host_header, port)
            .map(|(h, _)| normalize_host(&h))
            .unwrap_or_default();
        if hdr_host != normalize_host(&url_host) {
            inner.record_blocked(
                &url_host,
                host_if_ip(&url_host),
                port,
                "spoofed Host header mismatch",
            );
            send_http_error(
                reader.get_mut(),
                403,
                "egress blocked: Host header mismatch",
            )
            .await?;
            return Ok(());
        }
    }

    let matcher = inner.matcher();
    if let Err(reason) = matcher.evaluate_host(&url_host) {
        inner.record_blocked(&url_host, host_if_ip(&url_host), port, &reason);
        send_http_error(reader.get_mut(), 403, &format!("egress blocked: {reason}")).await?;
        return Ok(());
    }

    if chunked {
        send_http_error(
            reader.get_mut(),
            411,
            "chunked request bodies are not supported by this proxy; use HTTPS",
        )
        .await?;
        return Ok(());
    }
    if content_length > MAX_PLAIN_BODY {
        send_http_error(reader.get_mut(), 413, "request body too large").await?;
        return Ok(());
    }
    let mut body = vec![0u8; content_length];
    if !body.is_empty() {
        reader.read_exact(&mut body).await?;
    }

    let mut upstream = match safe_dial(&inner, &matcher, &url_host, port).await {
        Ok(conn) => conn,
        Err(DialError::Blocked { ip, reason }) => {
            inner.record_blocked(&url_host, &ip, port, &reason);
            send_http_error(reader.get_mut(), 403, &format!("egress blocked: {reason}")).await?;
            return Ok(());
        }
        Err(DialError::Io(e)) => {
            send_http_error(reader.get_mut(), 502, &format!("upstream dial failed: {e}")).await?;
            return Ok(());
        }
    };

    let mut out = format!("{method} {path} {version}\r\n");
    let mut saw_host = false;
    for (k, v) in &headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "connection"
                | "proxy-connection"
                | "proxy-authorization"
                | "keep-alive"
                | "te"
                | "trailers"
                | "upgrade"
        ) {
            continue;
        }
        if kl == "host" {
            saw_host = true;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !saw_host {
        out.push_str(&format!("Host: {authority}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");

    upstream.write_all(out.as_bytes()).await?;
    if !body.is_empty() {
        upstream.write_all(&body).await?;
    }
    let mut client = reader.into_inner();
    let _ = tokio::io::copy(&mut upstream, &mut client).await;
    Ok(())
}

/// `CONNECT <ip>:<port>`, which is what msb sends for every guest TCP connection.
/// When the IP alone does not decide, accept the tunnel, read the client's first bytes
/// and decide on the TLS SNI / HTTP Host they carry, before anything reaches upstream.
async fn connect_by_ip(
    mut reader: AsyncBufReader<TcpStream>,
    inner: Arc<ProxyInner>,
    ip: IpAddr,
    port: u16,
) -> std::io::Result<()> {
    let ip_s = ip.to_string();
    let verdict = inner.matcher().by_ip(ip);
    if let IpVerdict::Deny(reason) = &verdict {
        inner.record_blocked("", &ip_s, port, reason);
        send_http_error(reader.get_mut(), 403, &format!("egress blocked: {reason}")).await?;
        return Ok(());
    }
    reader
        .get_mut()
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let mut first = Vec::new();
    let mut host = String::new();
    if verdict == IpVerdict::NeedHost {
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        let mut tmp = [0u8; 4096];
        while first.len() < SNIFF_MAX {
            let want = tmp.len().min(SNIFF_MAX - first.len());
            let n = match tokio::time::timeout_at(deadline, reader.read(&mut tmp[..want])).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => break,
            };
            first.extend_from_slice(&tmp[..n]);
            if sniff_host(&first).1 {
                break;
            }
        }
        host = sniff_host(&first).0;
        if let Err(reason) = inner.decide_host(&host, ip).await {
            inner.record_blocked(&host, &ip_s, port, &reason);
            return Ok(());
        }
    }

    let target = inner
        .test_upstream_override
        .unwrap_or_else(|| SocketAddr::new(ip, port));
    let mut upstream = match tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(c)) => c,
        _ => return Ok(()),
    };
    // Rules may have changed while we sniffed and dialled.
    let recheck = match inner.matcher().by_ip(ip) {
        IpVerdict::Allow => Ok(()),
        IpVerdict::Deny(reason) => Err(reason),
        IpVerdict::NeedHost => inner.matcher().by_host(&host).map(|_| ()),
    };
    if let Err(reason) = recheck {
        inner.record_blocked(&host, &ip_s, port, &reason);
        return Ok(());
    }

    if !first.is_empty() {
        upstream.write_all(&first).await?;
    }
    let pending = reader.buffer().to_vec();
    if !pending.is_empty() {
        upstream.write_all(&pending).await?;
    }
    let mut client = reader.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

enum DialError {
    Blocked { ip: String, reason: String },
    Io(std::io::Error),
}

async fn safe_dial(
    inner: &ProxyInner,
    matcher: &Matcher,
    host: &str,
    port: u16,
) -> Result<TcpStream, DialError> {
    let norm = normalize_host(host);

    if let Some(ip_override) = inner.test_resolved_ip_override {
        if let Err(reason) = matcher.evaluate_resolved_ip(ip_override) {
            return Err(DialError::Blocked {
                ip: ip_override.to_string(),
                reason,
            });
        }
        if let Some(target) = inner.test_upstream_override {
            return TcpStream::connect(target).await.map_err(DialError::Io);
        }
    }

    if let Ok(ip) = IpAddr::from_str(&norm) {
        if let Err(reason) = matcher.evaluate_resolved_ip(ip) {
            return Err(DialError::Blocked {
                ip: ip.to_string(),
                reason,
            });
        }
        let target = inner
            .test_upstream_override
            .unwrap_or_else(|| SocketAddr::new(ip, port));
        return TcpStream::connect(target).await.map_err(DialError::Io);
    }

    let addrs: Vec<SocketAddr> = lookup_host((norm.as_str(), port))
        .await
        .map_err(DialError::Io)?
        .collect();
    if addrs.is_empty() {
        return Err(DialError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no IP addresses resolved for {host}"),
        )));
    }
    for sa in &addrs {
        if let Err(reason) = matcher.evaluate_resolved_ip(sa.ip()) {
            return Err(DialError::Blocked {
                ip: sa.ip().to_string(),
                reason,
            });
        }
    }

    if let Some(target) = inner.test_upstream_override {
        return TcpStream::connect(target).await.map_err(DialError::Io);
    }

    let mut last_err = None;
    for sa in addrs {
        match TcpStream::connect(sa).await {
            Ok(conn) => return Ok(conn),
            Err(e) => last_err = Some(e),
        }
    }
    Err(DialError::Io(
        last_err.unwrap_or_else(|| std::io::Error::other("dial failed")),
    ))
}

async fn send_http_error(stream: &mut TcpStream, code: u16, msg: &str) -> std::io::Result<()> {
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        411 => "Length Required",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
        msg.len()
    );
    stream.write_all(resp.as_bytes()).await
}

fn split_host_port_default(input: &str, default_port: u16) -> Option<(String, u16)> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        if let Some(p_str) = tail.strip_prefix(':') {
            let p: u16 = p_str.parse().ok()?;
            return Some((ip.to_string(), p));
        }
        return Some((ip.to_string(), default_port));
    }
    if s.matches(':').count() == 1 {
        let (h, p_str) = s.split_once(':')?;
        let p: u16 = p_str.parse().ok()?;
        return Some((h.to_string(), p));
    }
    Some((s.to_string(), default_port))
}

fn host_if_ip(host: &str) -> &str {
    if IpAddr::from_str(&normalize_host(host)).is_ok() {
        host
    } else {
        ""
    }
}

/// JSON-line RPC handler on the `0600` Unix control socket.
async fn handle_control_conn(stream: UnixStream, inner: Arc<ProxyInner>) -> std::io::Result<()> {
    let mut reader = AsyncBufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }
    let req: crate::control::ControlRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let resp = crate::control::ControlResponse::Error {
                message: e.to_string(),
            };
            let s = serde_json::to_string(&resp).unwrap_or_default() + "\n";
            reader.get_mut().write_all(s.as_bytes()).await?;
            return Ok(());
        }
    };

    let (resp, should_shutdown) = match req {
        crate::control::ControlRequest::Health => (crate::control::ControlResponse::Ok, false),
        crate::control::ControlRequest::GetPolicy => (
            crate::control::ControlResponse::Policy(inner.policy()),
            false,
        ),
        crate::control::ControlRequest::UpdatePolicy(next) => match inner.update_policy(&next) {
            Ok(pol) => (crate::control::ControlResponse::Policy(pol), false),
            Err(e) => (
                crate::control::ControlResponse::Error {
                    message: e.to_string(),
                },
                false,
            ),
        },
        crate::control::ControlRequest::Blocked => (
            crate::control::ControlResponse::Blocked(inner.blocked()),
            false,
        ),
        crate::control::ControlRequest::Shutdown => (crate::control::ControlResponse::Ok, true),
    };

    let payload = serde_json::to_string(&resp).unwrap_or_default() + "\n";
    reader.get_mut().write_all(payload.as_bytes()).await?;
    reader.get_mut().flush().await?;

    if should_shutdown {
        inner.shutdown.notify_waiters();
    }
    Ok(())
}

/// Reads persisted blocked connections from a JSONL file.
pub fn read_blocked_file(path: &Path) -> Result<Vec<BlockedConnection>, EgressError> {
    let f = File::open(path)?;
    let reader = BufReader::new(f);
    let mut out = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(bc) = serde_json::from_str::<BlockedConnection>(trimmed) {
            out.push(bc);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::control::ControlClient;
    use crate::policy::EgressMode;

    #[tokio::test]
    async fn proxy_connect_live_update_and_blocked_log() {
        // Start a local echo server to serve as mock upstream.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("glassbox-egress-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let blocked_path = dir.join("blocked.jsonl");
        let sock_path = dir.join("proxy.sock");

        let proxy = Proxy::new(ProxyOptions {
            policy: NetworkPolicy {
                egress: EgressMode::Allowlist,
                allow: vec!["api.anthropic.com".into()],
                deny: vec![],
            },
            blocked_path: Some(blocked_path.clone()),
            max_blocked: 100,
            test_upstream_override: Some(upstream_addr),
            test_resolved_ip_override: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        })
        .unwrap();

        let handle = proxy.start("127.0.0.1:0", Some(&sock_path)).await.unwrap();

        // 1. Disallowed host gets 403 and is logged.
        let mut c = TcpStream::connect(handle.addr).await.unwrap();
        c.write_all(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(resp_str.contains("403 Forbidden"), "got: {resp_str}");

        // 2. Allowed host gets 200 Connection Established.
        let mut c2 = TcpStream::connect(handle.addr).await.unwrap();
        c2.write_all(
            b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
        )
        .await
        .unwrap();
        let n = c2.read(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(
            resp_str.contains("200 Connection Established"),
            "got: {resp_str}"
        );

        // 3. Live update via Unix control socket.
        let ctrl = ControlClient::new(&sock_path);
        ctrl.health().await.unwrap();
        let blocked = ctrl.blocked().await.unwrap();
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].host, "evil.example.com");

        ctrl.update_policy(&NetworkPolicy {
            egress: EgressMode::Allowlist,
            allow: vec!["api.anthropic.com".into(), "evil.example.com".into()],
            deny: vec![],
        })
        .await
        .unwrap();

        let mut c3 = TcpStream::connect(handle.addr).await.unwrap();
        c3.write_all(
            b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n",
        )
        .await
        .unwrap();
        let n = c3.read(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(
            resp_str.contains("200 Connection Established"),
            "got: {resp_str}"
        );

        let on_disk = read_blocked_file(&blocked_path).unwrap();
        assert_eq!(on_disk.len(), 1);

        handle.shutdown();
        up_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Upstream that echoes back whatever it receives first, so a test can tell whether
    /// the sniffed bytes reached it.
    async fn echo_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let t = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });
        (addr, t)
    }

    /// CONNECT to an IP (what msb sends), then send `first`; returns the CONNECT reply
    /// and whatever came back through the tunnel.
    async fn tunnel(proxy: SocketAddr, ip: &str, first: &[u8]) -> (String, Vec<u8>) {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT {ip}:443 HTTP/1.1\r\nHost: {ip}:443\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = vec![0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        let reply = String::from_utf8_lossy(&resp[..n]).to_string();
        if !reply.contains("200") {
            return (reply, Vec::new());
        }
        c.write_all(first).await.unwrap();
        let mut back = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut back)).await;
        (reply, back)
    }

    #[tokio::test]
    async fn ip_connect_decided_by_sni_and_host() {
        let (up, up_task) = echo_upstream().await;
        let proxy = Proxy::new(ProxyOptions {
            policy: NetworkPolicy {
                egress: EgressMode::Allowlist,
                allow: vec!["api.anthropic.com".into(), "*.pythonhosted.org".into()],
                deny: vec![],
            },
            test_upstream_override: Some(up),
            // Every allowlisted name "resolves" to 93.184.216.34 in this test.
            test_resolved_ip_override: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            ..Default::default()
        })
        .unwrap();
        let handle = proxy.start("127.0.0.1:0", None).await.unwrap();

        // Allowlisted SNI on the IP it resolves to: tunnelled, ClientHello forwarded intact.
        let hello = crate::sniff::client_hello("api.anthropic.com");
        let (reply, back) = tunnel(handle.addr, "93.184.216.34", &hello).await;
        assert!(reply.contains("200 Connection Established"), "{reply}");
        assert_eq!(back, hello, "first bytes must reach upstream unchanged");

        // Wildcard rule via the HTTP Host header.
        let get = b"GET /simple/ HTTP/1.1\r\nHost: files.pythonhosted.org\r\n\r\n";
        let (_, back) = tunnel(handle.addr, "93.184.216.34", get).await;
        assert_eq!(back, get.to_vec());

        // Name not on the allowlist: closed before anything reaches upstream.
        let (_, back) = tunnel(
            handle.addr,
            "93.184.216.34",
            &crate::sniff::client_hello("evil.com"),
        )
        .await;
        assert!(back.is_empty());

        // Allowlisted name, but towards an address it does not resolve to (faked SNI).
        let (_, back) = tunnel(handle.addr, "198.51.100.7", &hello).await;
        assert!(back.is_empty());

        // No name at all (raw TCP): refused under an allowlist.
        let (_, back) = tunnel(handle.addr, "93.184.216.34", b"SSH-2.0-x\r\n").await;
        assert!(back.is_empty());

        // Private addresses never get as far as sniffing.
        let (reply, _) = tunnel(handle.addr, "10.0.0.5", &hello).await;
        assert!(reply.contains("403"), "{reply}");

        let reasons: Vec<String> = handle.blocked().into_iter().map(|b| b.reason).collect();
        assert_eq!(
            reasons,
            vec![
                "host not in allowlist",
                "host does not resolve to the dialled address",
                "no host name (TLS SNI or HTTP Host) to match the allowlist",
                "private or metadata address blocked",
            ]
        );
        handle.shutdown();
        up_task.abort();
    }

    #[tokio::test]
    async fn ip_connect_public_mode_applies_host_deny_rules() {
        let (up, up_task) = echo_upstream().await;
        let proxy = Proxy::new(ProxyOptions {
            policy: NetworkPolicy {
                egress: EgressMode::Public,
                allow: vec![],
                deny: vec!["*.evil.example".into(), "203.0.113.9".into()],
            },
            test_upstream_override: Some(up),
            ..Default::default()
        })
        .unwrap();
        let handle = proxy.start("127.0.0.1:0", None).await.unwrap();

        let ok = crate::sniff::client_hello("example.com");
        assert_eq!(tunnel(handle.addr, "93.184.216.34", &ok).await.1, ok);
        // Public mode lets nameless traffic through.
        assert_eq!(
            tunnel(handle.addr, "93.184.216.34", b"SSH-2.0-x\r\n")
                .await
                .1,
            b"SSH-2.0-x\r\n"
        );
        let bad = crate::sniff::client_hello("a.evil.example");
        assert!(tunnel(handle.addr, "93.184.216.34", &bad)
            .await
            .1
            .is_empty());
        assert!(tunnel(handle.addr, "203.0.113.9", &ok)
            .await
            .0
            .contains("403"));
        assert!(tunnel(handle.addr, "169.254.169.254", &ok)
            .await
            .0
            .contains("403"));
        handle.shutdown();
        up_task.abort();
    }
}
