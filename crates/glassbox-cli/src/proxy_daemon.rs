//! Spawns and manages the detached per-sandbox egress proxy daemon (`glassbox __proxy`).

use std::fs::OpenOptions;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use glassbox_egress::{ControlClient, NetworkPolicy, Proxy, ProxyOptions};
use serde::{Deserialize, Serialize};

use crate::state::Record;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub addr: String,
    pub pid: i32,
    pub control_sock: String,
}

/// Launches `glassbox __proxy` in its own session (`setsid`) and waits until its
/// Unix control socket responds to a health check. Everything it keeps lives in
/// the family dir, apart from any one sandbox, since forks share it.
pub async fn spawn_sandbox_proxy(proxy_dir: &Path, policy: &NetworkPolicy) -> Result<ProxyInfo> {
    let exe = std::env::current_exe().context("resolve current glassbox executable")?;
    let policy_json = serde_json::to_string(policy)?;

    let info_path = proxy_dir.join("proxy.json");
    let sock_path = proxy_dir.join("proxy.sock");
    let blocked_path = proxy_dir.join("blocked.jsonl");
    let log_path = proxy_dir.join("proxy.log");

    let _ = std::fs::remove_file(&info_path);
    let _ = std::fs::remove_file(&sock_path);

    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let log_err = log_out.try_clone()?;

    let mut cmd = Command::new(&exe);
    cmd.arg("__proxy")
        .arg("--info")
        .arg(&info_path)
        .arg("--sock")
        .arg(&sock_path)
        .arg("--blocked")
        .arg(&blocked_path)
        .arg("--policy")
        .arg(&policy_json)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    // Detach into a new session so the proxy outlives `glassbox create`.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn().context("spawn detached egress proxy")?;
    let pid = child.id() as i32;

    let deadline = Instant::now() + Duration::from_secs(3);
    let ctrl = ControlClient::new(&sock_path);
    while Instant::now() < deadline {
        if let Ok(raw) = std::fs::read_to_string(&info_path) {
            if let Ok(mut info) = serde_json::from_str::<ProxyInfo>(&raw) {
                if !info.addr.is_empty() && ctrl.health().await.is_ok() {
                    info.pid = pid;
                    info.control_sock = sock_path.to_string_lossy().to_string();
                    return Ok(info);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    bail!("timed out waiting for per-sandbox egress proxy to become healthy")
}

/// Gracefully shuts down a detached egress proxy. Only the control socket is used:
/// signalling a recorded PID could hit an unrelated process once the proxy is gone.
/// SIGTERM by PID is the fallback only while that socket still answers.
pub async fn stop_sandbox_proxy(rec: &Record) {
    if rec.control_sock.is_empty() {
        return;
    }
    let ctrl = ControlClient::new(&rec.control_sock);
    let asked = tokio::time::timeout(Duration::from_secs(2), ctrl.shutdown()).await;
    if !matches!(asked, Ok(Ok(_))) && rec.proxy_pid > 0 && ctrl.health().await.is_ok() {
        unsafe {
            libc::kill(rec.proxy_pid, libc::SIGTERM);
        }
    }
}

/// Runs the internal `__proxy` daemon until shutdown or SIGTERM/SIGINT.
pub async fn run_proxy_daemon(
    info_path: Option<PathBuf>,
    sock_path: Option<PathBuf>,
    blocked_path: Option<PathBuf>,
    policy_json: &str,
) -> Result<()> {
    let policy: NetworkPolicy =
        serde_json::from_str(policy_json).context("invalid egress policy JSON")?;
    let proxy = Proxy::new(ProxyOptions {
        policy,
        blocked_path,
        ..Default::default()
    })?;
    let handle = proxy.start("127.0.0.1:0", sock_path.as_deref()).await?;

    if let Some(ref info_file) = info_path {
        let info = ProxyInfo {
            addr: handle.addr.to_string(),
            pid: std::process::id() as i32,
            control_sock: sock_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
        };
        std::fs::write(info_file, serde_json::to_vec(&info)?)?;
    }

    tokio::select! {
        _ = handle.wait() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    handle.shutdown();
    if let Some(ref sp) = sock_path {
        let _ = std::fs::remove_file(sp);
    }
    Ok(())
}
