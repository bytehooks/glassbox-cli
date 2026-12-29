use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use glassbox_egress::NetworkPolicy;
use glassbox_policy::FilePolicy;

use crate::cli::{CreateArgs, ExecArgs, ForkArgs, LsArgs, RmArgs, RunArgs, SharedCreateArgs};
use crate::proxy_daemon::{spawn_sandbox_proxy, stop_sandbox_proxy};
use crate::state::{Record, SandboxStatus, Store};
use crate::vm::{CreateOptions, ExecOptions};
use crate::App;

fn parse_memory_mib(raw: &str) -> Result<u32> {
    let s = raw.trim().to_ascii_uppercase();
    if s.is_empty() {
        return Ok(512);
    }
    let (num_str, mult) = if let Some(n) = s
        .strip_suffix("GIB")
        .or_else(|| s.strip_suffix("GB"))
        .or_else(|| s.strip_suffix('G'))
    {
        (n.trim(), 1024u32)
    } else if let Some(n) = s
        .strip_suffix("MIB")
        .or_else(|| s.strip_suffix("MB"))
        .or_else(|| s.strip_suffix('M'))
    {
        (n.trim(), 1u32)
    } else {
        (s.as_str(), 1u32)
    };
    let val: u32 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid --memory value {raw:?}"))?;
    let mib = val.saturating_mul(mult);
    if !(128..=16384).contains(&mib) {
        bail!("--memory must be between 128M and 16384M (got {mib}M)");
    }
    Ok(mib)
}

fn parse_env(entries: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for e in entries {
        let Some((k, v)) = e.split_once('=') else {
            bail!("invalid --env {e:?} (expected KEY=VALUE)");
        };
        if k.trim().is_empty() {
            bail!("invalid --env {e:?} (empty key)");
        }
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

async fn create_sandbox(app: &App, image: &str, args: &SharedCreateArgs) -> Result<Record> {
    if !(1..=8).contains(&args.cpus) {
        bail!("--cpus must be between 1 and 8 (got {})", args.cpus);
    }
    let memory_mib = parse_memory_mib(&args.memory)?;
    let env_map = parse_env(&args.env)?;
    let net_policy = NetworkPolicy::parse_spec(&args.net, &args.net_deny)?;
    let file_policy = FilePolicy {
        read_only: args.read_only.clone(),
        hidden: args.hidden.clone(),
    }
    .normalize()?;

    let rt = app.runtime();
    if args.capture && rt.toolkit_dir.is_none() {
        eprintln!(
            "warn: capture toolkit not installed; booting without activity capture (see `glassbox doctor`)"
        );
    }
    app.paths.ensure_dirs()?;
    let id = Store::new_id();
    let msb_name = args.name.clone().unwrap_or_else(|| id.clone());
    if app
        .store
        .list()?
        .iter()
        .any(|r| r.msb_name == msb_name && r.status.is_live())
    {
        bail!("a sandbox named {msb_name:?} already exists");
    }
    let (family_id, family_dir) = app.store.init_family_dir()?;
    let (sbx_dir, capture_dir) = app.store.init_sandbox_dirs(&id, &family_id)?;
    let proxy_info = match spawn_sandbox_proxy(&family_dir, &net_policy).await {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&family_dir);
            let _ = std::fs::remove_dir_all(&sbx_dir);
            return Err(e);
        }
    };

    let mut rec = Record {
        id: id.clone(),
        msb_name: msb_name.clone(),
        image: image.to_string(),
        status: SandboxStatus::Starting,
        created_at_unix_ms: Store::now_unix_ms(),
        last_error: None,
        parent_id: None,
        network: Some(net_policy),
        files: file_policy.clone(),
        cpus: args.cpus,
        memory_mib,
        capture: args.capture,
        capture_mounted: false,
        run_as_root: args.run_as_root,
        env: env_map.clone(),
        family_id: family_id.clone(),
        proxy_addr: proxy_info.addr.clone(),
        proxy_pid: proxy_info.pid,
        control_sock: proxy_info.control_sock,
        capture_dir: capture_dir.to_string_lossy().to_string(),
        blocked_path: family_dir
            .join("blocked.jsonl")
            .to_string_lossy()
            .to_string(),
    };
    app.store.save(&rec)?;

    let res = rt
        .create(CreateOptions {
            name: msb_name,
            image: image.to_string(),
            cpus: args.cpus,
            memory_mib,
            env: env_map,
            workdir: args.workdir.clone(),
            proxy_addr: proxy_info.addr,
            files: file_policy,
            capture: args
                .capture
                .then(|| (app.store.family_capture_root(&family_id), id.clone())),
            boot_dir: app.store.family_boot_dir(&family_id),
            run_as_root: args.run_as_root,
        })
        .await;

    let booted = match res {
        Ok(b) => b,
        Err(err) => {
            rec.status = SandboxStatus::Failed;
            rec.last_error = Some(format!("{err:#}"));
            let _ = app.store.save(&rec);
            release_proxy(app, &rec, true).await;
            return Err(err);
        }
    };

    rec.capture_mounted = booted.capture_mounted;
    rec.status = SandboxStatus::Running;
    app.store.save(&rec)?;
    let _ = app.store.set_last(&rec.id);
    Ok(rec)
}

/// Stops the family's egress proxy once no live member (a fork, or its source) still
/// uses it, and deletes the family dir once no record refers to it. `keeping` says
/// whether `rec` itself stays on disk (its capture and the blocked-connection log are
/// in that dir).
async fn release_proxy(app: &App, rec: &Record, keeping: bool) {
    let others = app.store.family_members(rec).unwrap_or_default();
    if !others.iter().any(|r| r.status.is_live()) {
        stop_sandbox_proxy(rec).await;
    }
    if others.is_empty() && !keeping && !rec.family_id.is_empty() {
        let _ = std::fs::remove_dir_all(app.store.family_dir(&rec.family_id));
    }
}

pub async fn cmd_create(app: &App, args: CreateArgs) -> Result<()> {
    let rec = create_sandbox(app, &args.image, &args.create).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&rec)?);
    } else {
        println!("{}", rec.id);
    }
    Ok(())
}

pub async fn cmd_run(app: &App, args: RunArgs) -> Result<i32> {
    let mut rec = create_sandbox(app, &args.image, &args.create).await?;
    let rt = app.runtime();

    let user = if args.create.run_as_root {
        None
    } else {
        Some("nobody".to_string())
    };
    let exec_res = rt
        .exec(ExecOptions {
            name: rec.msb_name.clone(),
            command: args.command,
            workdir: args.create.workdir,
            env: BTreeMap::new(),
            user,
            timeout: args.timeout.map(Duration::from_secs),
        })
        .await;

    if args.keep {
        eprintln!("kept {} running (glassbox rm {} when done)", rec.id, rec.id);
    } else {
        // Guest writes reach the host lazily: flush them before the VM goes.
        if rec.capture_mounted {
            if let Err(e) = rt.flush_capture(&rec.msb_name).await {
                eprintln!("warn: could not flush the guest's capture files, recent events may be missing: {e:#}");
            }
        }
        match rt.remove(&rec.msb_name).await {
            Ok(()) => {
                rec.status = SandboxStatus::Stopped;
                let _ = app.store.save(&rec);
                release_proxy(app, &rec, true).await;
            }
            Err(e) => eprintln!(
                "warn: could not stop {} ({e:#}); remove it with `glassbox rm {}`",
                rec.id, rec.id
            ),
        }
    }

    exec_res
}

pub fn cmd_ls(app: &App, args: LsArgs) -> Result<()> {
    let list = app.store.list()?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    if list.is_empty() {
        println!("No sandboxes found.");
        return Ok(());
    }

    println!(
        "{:<18} {:<18} {:<20} {:<10} {:<10} {:<8} CREATED",
        "ID", "NAME", "IMAGE", "STATUS", "EGRESS", "CAPTURE"
    );
    for rec in list {
        let egress = rec
            .network
            .as_ref()
            .map(|n| n.egress.to_string())
            .unwrap_or_else(|| "public".to_string());
        let created = DateTime::<Utc>::from_timestamp_millis(rec.created_at_unix_ms)
            .map(|dt| dt.format("%Y-%m-%d %H:%M:%SZ").to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "{:<18} {:<18} {:<20} {:<10} {:<10} {:<8} {}",
            rec.id, rec.msb_name, rec.image, rec.status, egress, rec.capture, created
        );
    }
    Ok(())
}

pub async fn cmd_exec(app: &App, args: ExecArgs) -> Result<i32> {
    let rec = app.store.resolve(&args.id)?;
    let env = parse_env(&args.env)?;
    let user = args.user.or_else(|| {
        if rec.run_as_root {
            None
        } else {
            Some("nobody".to_string())
        }
    });
    app.runtime()
        .exec(ExecOptions {
            name: rec.msb_name,
            command: args.command,
            workdir: args.workdir,
            env,
            user,
            timeout: args.timeout.map(Duration::from_secs),
        })
        .await
}

pub async fn cmd_rm(app: &App, args: RmArgs) -> Result<()> {
    let rt = app.runtime();
    for reference in &args.ids {
        let mut rec = app.store.resolve(reference)?;
        if rec.status.is_live() {
            // Keep the record if the VM could not be stopped: it would run on, untracked.
            rt.remove(&rec.msb_name)
                .await
                .with_context(|| format!("stop {} ({})", rec.id, rec.msb_name))?;
        }
        rec.status = SandboxStatus::Removed;
        app.store.save(&rec)?;
        release_proxy(app, &rec, args.keep_activity).await;
        if !args.keep_activity {
            app.store.delete(&rec)?;
        }
        println!("removed {} ({})", rec.id, rec.msb_name);
    }
    Ok(())
}

pub async fn cmd_pause(app: &App, id: &str, resume: bool) -> Result<()> {
    let mut rec = app.store.resolve(id)?;
    let rt = app.runtime();
    if resume {
        rt.resume(&rec.msb_name).await?;
        rec.status = SandboxStatus::Running;
    } else {
        rt.pause(&rec.msb_name).await?;
        rec.status = SandboxStatus::Paused;
    }
    app.store.save(&rec)?;
    println!("{} {} ({})", rec.status, rec.id, rec.msb_name);
    Ok(())
}

pub async fn cmd_fork(app: &App, args: ForkArgs) -> Result<()> {
    let src = app.store.resolve(&args.id)?;
    if !matches!(src.status, SandboxStatus::Running | SandboxStatus::Paused) {
        bail!(
            "{} is {}; only a running or paused sandbox can be forked",
            src.id,
            src.status
        );
    }
    let child_id = Store::new_id();
    let child_name = args.name.unwrap_or_else(|| child_id.clone());
    if app
        .store
        .list()?
        .iter()
        .any(|r| r.msb_name == child_name && r.status.is_live())
    {
        bail!("a sandbox named {child_name:?} already exists");
    }
    let (_, child_capture) = app.store.init_sandbox_dirs(&child_id, &src.family_id)?;

    // The child's capture starts as the source's history up to the fork; its own
    // tracers then append to that copy, in the child's own dir.
    let rt = app.runtime();
    let forked = if src.capture_mounted {
        let src_dir = std::path::PathBuf::from(&src.capture_dir);
        let cut = capture_sizes(&src_dir);
        let dst = child_capture.clone();
        rt.fork(
            &src.msb_name,
            &child_name,
            Some((child_id.clone(), move || copy_capture(&src_dir, &dst, &cut))),
        )
        .await
    } else {
        rt.fork(
            &src.msb_name,
            &child_name,
            None::<(String, fn() -> Result<()>)>,
        )
        .await
    };
    if let Err(e) = forked {
        // msb may have catalogued the child before failing to start it.
        let _ = rt.remove(&child_name).await;
        let _ = std::fs::remove_dir_all(&child_capture);
        let _ = std::fs::remove_dir_all(app.store.sandbox_dir(&child_id));
        return Err(e);
    }

    let child = Record {
        id: child_id.clone(),
        msb_name: child_name,
        image: src.image.clone(),
        status: SandboxStatus::Running,
        created_at_unix_ms: Store::now_unix_ms(),
        last_error: None,
        parent_id: Some(src.id.clone()),
        network: src.network.clone(),
        files: src.files.clone(),
        cpus: src.cpus,
        memory_mib: src.memory_mib,
        capture: src.capture,
        capture_mounted: src.capture_mounted,
        run_as_root: src.run_as_root,
        env: src.env.clone(),
        // Same proxy (msb hands it over to the fork): same egress rules as the source.
        family_id: src.family_id.clone(),
        proxy_addr: src.proxy_addr.clone(),
        proxy_pid: src.proxy_pid,
        control_sock: src.control_sock.clone(),
        capture_dir: child_capture.to_string_lossy().to_string(),
        blocked_path: src.blocked_path.clone(),
    };
    app.store.save(&child)?;
    let _ = app.store.set_last(&child.id);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&child)?);
    } else {
        println!("{}", child.id);
        eprintln!(
            "note: {} shares egress rules with {}; `glassbox net` on either changes both",
            child.id, src.id
        );
    }
    Ok(())
}

/// Sizes of a source's capture files, taken just before a fork.
fn capture_sizes(dir: &Path) -> BTreeMap<std::ffi::OsString, u64> {
    let mut out = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if let Ok(m) = e.metadata() {
                if m.is_file() {
                    out.insert(e.file_name(), m.len());
                }
            }
        }
    }
    out
}

/// Copies a source's capture files into a fork's capture dir, each cut at its size in
/// `cut` (and back to its last complete line), so events the source logged after the
/// fork stay out of the fork's history. The readiness marker is not copied.
fn copy_capture(src: &Path, dst: &Path, cut: &BTreeMap<std::ffi::OsString, u64>) -> Result<()> {
    use std::io::Read;
    for (name, &len) in cut {
        if name == "ready" {
            continue;
        }
        let path = src.join(name);
        let mut data = Vec::new();
        match std::fs::File::open(&path) {
            Ok(f) => {
                f.take(len).read_to_end(&mut data)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        }
        if let Some(last_nl) = data.iter().rposition(|&b| b == b'\n') {
            data.truncate(last_nl + 1);
        } else {
            data.clear();
        }
        std::fs::write(dst.join(name), &data)
            .with_context(|| format!("write fork capture file {}", name.to_string_lossy()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_capture_copy_stops_at_the_fork() {
        let base = std::env::temp_dir().join(format!("glassbox-fork-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (src, dst) = (base.join("src"), base.join("dst"));
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("process.jsonl"), "{\"a\":1}\n{\"b\":2}\n").unwrap();
        std::fs::write(src.join("ready"), "ok\n").unwrap();
        let cut = capture_sizes(&src);
        // The source keeps logging after the fork, including a half-written line.
        std::fs::write(
            src.join("process.jsonl"),
            "{\"a\":1}\n{\"b\":2}\n{\"after\":3}\n{\"par",
        )
        .unwrap();
        copy_capture(&src, &dst, &cut).unwrap();
        assert_eq!(
            std::fs::read_to_string(dst.join("process.jsonl")).unwrap(),
            "{\"a\":1}\n{\"b\":2}\n"
        );
        assert!(!dst.join("ready").exists());
        assert!(!dst.join("sub").exists());

        // A partial last line at fork time is dropped.
        std::fs::write(src.join("process.jsonl"), "{\"a\":1}\n{\"pa").unwrap();
        let cut = capture_sizes(&src);
        copy_capture(&src, &dst, &cut).unwrap();
        assert_eq!(
            std::fs::read_to_string(dst.join("process.jsonl")).unwrap(),
            "{\"a\":1}\n"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn memory_and_env_parsing() {
        assert_eq!(parse_memory_mib("2G").unwrap(), 2048);
        assert_eq!(parse_memory_mib("512m").unwrap(), 512);
        assert!(parse_memory_mib("64M").is_err());
        assert!(parse_env(&["=x".into()]).is_err());
        assert_eq!(parse_env(&["A=b=c".into()]).unwrap()["A"], "b=c");
    }
}
