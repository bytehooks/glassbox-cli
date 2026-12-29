//! Direct Rust integration with the `microsandbox` (`=0.8.7`) Cargo crate.
//!
//! Instead of shelling out to the `msb` CLI, GlassBox builds sandboxes directly
//! via `microsandbox::LocalContext` and `SandboxBuilder`, wiring:
//! - the per-sandbox host egress proxy (`builder.proxy(|p| p.http_connect(...))`),
//! - hidden paths (`Patch::Remove`),
//! - msb's `restricted` security profile for everything that runs in the guest: no
//!   CAP_SYS_ADMIN (so no mount or umount, even as root) and `no_new_privs`,
//! - for capture or `--read-only`, the family's boot dir as a read-only mount at
//!   [`GUEST_BOOT_DIR`] and the family's capture dir at [`GUEST_CAPTURE_DIR`].
//!
//! The GlassBox build of msb runs the boot dir's `hook boot` once per boot as full root,
//! inside msb's workload cgroup, before anything else runs. That is the only privileged step:
//! it does the read-only remounts and leaves a capture helper running. Restricted root execs
//! then ask the helper to start the tracers (`hook start`). A custom PID 1 would also get
//! the privileges, but msb refuses to live-fork a VM whose PID 1 is not its agent.
//!
//! The runtime's own paths (`MSB_PATH`, `MSB_LIBKRUNFW_PATH`) are set once in
//! `main`, before any thread starts.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use glassbox_policy::FilePolicy;
use microsandbox::context::Context;
use microsandbox::sandbox::{Patch, SecurityProfile};
use microsandbox::{
    ExecEvent, ExternalMountRestorePolicy, LocalContext, MicrosandboxError, Sandbox,
};

use crate::config::{GUEST_BOOT_DIR, GUEST_CAPTURE_DIR, GUEST_HOOK_PATH};
use crate::installer::TOOLKIT_FILES;

/// Native `microsandbox` runtime driver.
pub struct VmRuntime {
    pub toolkit_dir: Option<PathBuf>,
}

/// Parameters for booting a new microVM sandbox.
pub struct CreateOptions {
    pub name: String,
    pub image: String,
    pub cpus: u8,
    pub memory_mib: u32,
    pub env: BTreeMap<String, String>,
    pub workdir: Option<String>,
    pub proxy_addr: String,
    pub files: Option<FilePolicy>,
    /// Capture (needs the toolkit): the family's host capture root, mounted at
    /// [`GUEST_CAPTURE_DIR`], and this sandbox's subdir name in it.
    pub capture: Option<(PathBuf, String)>,
    /// The family's host boot dir, mounted at [`GUEST_BOOT_DIR`] when the toolkit is
    /// needed: the toolkit's files and the read-only path list.
    pub boot_dir: PathBuf,
    pub run_as_root: bool,
}

/// Parameters for running a command inside an existing microVM sandbox.
pub struct ExecOptions {
    pub name: String,
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub user: Option<String>,
    pub timeout: Option<Duration>,
}

/// What [`VmRuntime::create`] set up inside the guest.
pub struct Booted {
    /// The boot dir is mounted and its hook ran (needed for capture and read-only).
    pub toolkit_mounted: bool,
    /// The family capture root is bind-mounted at [`GUEST_CAPTURE_DIR`] and the
    /// tracers were started.
    pub capture_mounted: bool,
}

/// How long a hook command gets: `hook start` waits up to 15 s for the tracers to attach.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

impl VmRuntime {
    fn local_context(&self) -> Result<Arc<dyn Context>> {
        Ok(Arc::new(LocalContext::lazy()?))
    }

    /// Creates and boots a detached microVM via the `microsandbox` crate.
    ///
    /// Read-only paths are applied by the boot hook, so they need the toolkit and the
    /// GlassBox msb: without either this refuses to boot rather than run the workload
    /// unprotected.
    pub async fn create(&self, opts: CreateOptions) -> Result<Booted> {
        let read_only = opts
            .files
            .as_ref()
            .map(|f| f.read_only.clone())
            .unwrap_or_default();
        let toolkit = self.toolkit_dir.clone();
        if !read_only.is_empty() && toolkit.is_none() {
            bail!(
                "--read-only needs the capture toolkit (its boot hook does the read-only remounts); run `glassbox install` or `make toolkit`"
            );
        }

        let ctx = self.local_context()?;
        let mut builder = ctx
            .sandboxes()
            .builder(&opts.name)
            .image(opts.image)
            .cpus(opts.cpus.clamp(1, 8))
            .memory(opts.memory_mib)
            .security(SecurityProfile::Restricted)
            .quiet_logs();

        if let Some(ref wd) = opts.workdir {
            builder = builder.workdir(wd);
        }

        if !opts.proxy_addr.is_empty() {
            let addr = opts.proxy_addr.clone();
            builder = builder.proxy(move |p| p.http_connect(addr));
        }

        for (k, v) in &opts.env {
            builder = builder.env(k, v);
        }

        // Hidden paths are removed from the guest rootfs prior to boot.
        if let Some(ref files) = opts.files {
            for hidden in &files.hidden {
                builder = builder.add_patch(Patch::Remove {
                    path: hidden.clone(),
                });
            }
        }

        let capture_sub = opts.capture.as_ref().map(|(_, sub)| sub.clone());
        let mut capture = opts.capture.is_some() && toolkit.is_some();
        let toolkit_mounted = toolkit.is_some() && (capture || !read_only.is_empty());
        if toolkit_mounted {
            prepare_boot_dir(toolkit.as_deref().unwrap(), &opts.boot_dir, &read_only)?;
            let boot_dir = opts.boot_dir.clone();
            // Read-only from the host: the guest cannot change the hook or the tracers.
            builder = builder.volume(GUEST_BOOT_DIR, move |m| m.bind(boot_dir).readonly());

            if capture {
                let host_root = opts.capture.clone().unwrap().0;
                builder = builder.volume(GUEST_CAPTURE_DIR, move |m| m.bind(host_root));
            }
        }

        if !opts.run_as_root {
            builder = builder.user("nobody");
        }

        let sandbox: Sandbox = builder
            .detached(true)
            .create_detached()
            .await
            .context("microsandbox create_detached failed")?;

        if toolkit_mounted {
            // The hook ran before agentd accepted this exec: it has either applied every
            // read-only path or said why not. No result at all means a stock msb: then
            // read-only paths are refused, and capture is dropped with a warning.
            let no_hook = || {
                format!(
                    "the guest boot hook did not run: {} is not the GlassBox msb build (see `glassbox doctor`)",
                    std::env::var("MSB_PATH").unwrap_or_else(|_| "msb".into())
                )
            };
            let failure = match hook(&sandbox, &["status"]).await {
                Ok((0, _)) => None,
                Ok((4, _)) if read_only.is_empty() => {
                    eprintln!("warn: {}; booting without activity capture", no_hook());
                    capture = false;
                    None
                }
                Ok((4, _)) => Some(anyhow::anyhow!("{}; --read-only needs it", no_hook())),
                Ok((code, stderr)) => Some(anyhow::anyhow!(
                    "guest setup failed (exit {code}): {}",
                    stderr.trim()
                )),
                Err(e) => Some(e.context("guest setup failed")),
            };
            if let Some(e) = failure {
                let _ = sandbox.kill().await;
                let _ = ctx.sandboxes().remove(&opts.name).await;
                return Err(e);
            }
            if capture {
                let sub = capture_sub.as_deref().unwrap_or_default();
                if let Err(e) = start_capture(&sandbox, sub).await {
                    eprintln!("warn: {} runs without activity capture: {e:#}", opts.name);
                }
            }
        }
        sandbox.detach().await?;
        Ok(Booted {
            toolkit_mounted,
            capture_mounted: capture,
        })
    }

    /// Executes a command in an already running sandbox and streams stdout/stderr live.
    pub async fn exec(&self, opts: ExecOptions) -> Result<i32> {
        if opts.command.is_empty() {
            bail!("exec requires a command");
        }
        let ctx = self.local_context()?;
        let record = ctx
            .sandbox_ops()
            .get(ctx.clone(), &opts.name)
            .await
            .with_context(|| format!("lookup sandbox {:?}", opts.name))?;
        let sandbox = record
            .connect()
            .await
            .with_context(|| format!("connect to sandbox {:?}", opts.name))?;

        let cmd = opts.command[0].clone();
        let args = opts.command[1..].to_vec();
        let workdir = opts.workdir;
        let user = opts.user;
        let env = opts.env;
        let timeout = opts.timeout;

        let mut handle = sandbox
            .exec_stream_with(cmd, move |mut o| {
                o = o.args(args).tty(false).stdin_null();
                if let Some(wd) = workdir {
                    o = o.cwd(wd);
                }
                if let Some(u) = user {
                    o = o.user(u);
                }
                if !env.is_empty() {
                    o = o.envs(env);
                }
                if let Some(t) = timeout {
                    o = o.timeout(t);
                }
                o
            })
            .await
            .context("microsandbox exec_stream_with failed")?;

        let mut exit_code = 0i32;
        while let Some(ev) = handle.recv().await {
            match ev {
                ExecEvent::Stdout(data) => {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(&data);
                    let _ = out.flush();
                }
                ExecEvent::Stderr(data) => {
                    let mut err = std::io::stderr().lock();
                    let _ = err.write_all(&data);
                    let _ = err.flush();
                }
                ExecEvent::Exited { code } => {
                    exit_code = code;
                    break;
                }
                ExecEvent::Failed(fail) => {
                    bail!("guest exec failed: {fail:?}");
                }
                _ => {}
            }
        }
        Ok(exit_code)
    }

    /// Suspends a running sandbox keeping its memory and processes.
    pub async fn pause(&self, name: &str) -> Result<()> {
        let ctx = self.local_context()?;
        let sbx = ctx.sandboxes().get_for_control(name).await?;
        sbx.pause().await.context("microsandbox pause failed")?;
        Ok(())
    }

    /// Resumes a paused sandbox.
    pub async fn resume(&self, name: &str) -> Result<()> {
        let ctx = self.local_context()?;
        let sbx = ctx.sandboxes().get_for_control(name).await?;
        sbx.resume().await.context("microsandbox resume failed")?;
        Ok(())
    }

    /// Live-forks a running or paused sandbox into an independent CoW child.
    ///
    /// The source's egress proxy is a host-backed resource, which msb only lets a
    /// fork inherit with explicit consent (`dangerously_inherit_resources`). The child
    /// keeps using that proxy and the family's capture mount (msb cannot reattach a
    /// running guest's files to another host dir), so it shares the source's egress
    /// rules. With `capture`, `seed` first puts the source's history in the child's
    /// own capture subdir; then the child's copy of the capture helper replaces the
    /// tracers it inherited with new ones that append there.
    pub async fn fork(
        &self,
        source_name: &str,
        child_name: &str,
        capture: Option<(String, impl FnOnce() -> Result<()>)>,
    ) -> Result<()> {
        let ctx = self.local_context()?;
        let source = ctx.sandbox_ops().get(ctx.clone(), source_name).await?;
        let mut fork = source.fork(child_name).dangerously_inherit_resources();
        if capture.is_some() {
            // The source keeps appending to its capture files while the child starts; under
            // the strict policy msb refuses the fork for that. Relaxed leaves exactly those
            // files stale in the child, whose tracers are replaced below anyway.
            fork = fork.external_mount_policy(ExternalMountRestorePolicy::Relaxed);
        }
        let child = fork.fork().await.context("microsandbox fork failed")?;
        if let Some((sub, seed)) = capture {
            let restarted = match seed() {
                Ok(()) => start_capture(&child, &sub).await,
                Err(e) => Err(e),
            };
            if let Err(e) = restarted {
                eprintln!("warn: fork runs without activity capture: {e:#}");
            }
        }
        child.detach().await?;
        Ok(())
    }

    /// Flushes the guest's cached writes to the capture mount, so the host reads the
    /// activity up to now. Guest writes reach the host lazily otherwise.
    pub async fn flush_capture(&self, name: &str) -> Result<()> {
        let ctx = self.local_context()?;
        let sandbox = ctx
            .sandbox_ops()
            .get(ctx.clone(), name)
            .await?
            .connect()
            .await?;
        match hook(&sandbox, &["sync"]).await? {
            (0, _) => Ok(()),
            (code, stderr) => bail!("guest sync failed (exit {code}): {}", stderr.trim()),
        }
    }

    /// Stops (kills) a running sandbox and removes it from the microsandbox catalog.
    /// A sandbox msb no longer knows counts as removed.
    pub async fn remove(&self, name: &str) -> Result<()> {
        let ctx = self.local_context()?;
        match ctx.sandbox_ops().get(ctx.clone(), name).await {
            Ok(handle) => {
                let _ = handle.kill().await;
            }
            Err(MicrosandboxError::SandboxNotFound(_)) => return Ok(()),
            Err(e) => return Err(e).context("microsandbox lookup failed"),
        }
        match ctx.sandboxes().remove(name).await {
            Ok(()) | Err(MicrosandboxError::SandboxNotFound(_)) => Ok(()),
            Err(e) => Err(e).context("microsandbox remove failed"),
        }
    }
}

/// Fills a family's boot dir: the toolkit's files, hard-linked (copied across file
/// systems), and `read-only`, the paths the hook remounts read-only, one per line.
fn prepare_boot_dir(toolkit: &Path, dir: &Path, read_only: &[String]) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    for f in TOOLKIT_FILES {
        let (src, dst) = (toolkit.join(f), dir.join(f));
        let _ = std::fs::remove_file(&dst);
        if std::fs::hard_link(&src, &dst).is_err() {
            std::fs::copy(&src, &dst).with_context(|| format!("copy {}", src.display()))?;
        }
    }
    let list = dir.join("read-only");
    if read_only.is_empty() {
        let _ = std::fs::remove_file(&list);
    } else {
        std::fs::write(&list, format!("{}\n", read_only.join("\n")))?;
    }
    Ok(())
}

/// Has the guest's capture helper (re)start the tracers into `<capture mount>/<sub>`, and
/// waits until they are attached.
async fn start_capture(sandbox: &Sandbox, sub: &str) -> Result<()> {
    match hook(sandbox, &["start", sub]).await? {
        (0, _) => Ok(()),
        (code, stderr) => bail!("start capture (exit {code}): {}", stderr.trim()),
    }
}

/// Runs `hook <args>` as guest root under the restricted profile.
async fn hook(sandbox: &Sandbox, args: &[&str]) -> Result<(i32, String)> {
    run_quiet(
        sandbox,
        GUEST_HOOK_PATH,
        args.iter().map(|a| a.to_string()).collect(),
        BTreeMap::new(),
    )
    .await
}

/// Runs a command as guest root and returns its exit code and stderr.
async fn run_quiet(
    sandbox: &Sandbox,
    cmd: &str,
    args: Vec<String>,
    env: BTreeMap<String, String>,
) -> Result<(i32, String)> {
    let mut handle = sandbox
        .exec_stream_with(cmd.to_string(), move |o| {
            o.args(args)
                .tty(false)
                .stdin_null()
                .user("root")
                .envs(env)
                .timeout(SETUP_TIMEOUT)
        })
        .await
        .context("microsandbox exec failed")?;
    let mut stderr = Vec::new();
    while let Some(ev) = handle.recv().await {
        match ev {
            ExecEvent::Stderr(d) => stderr.extend_from_slice(&d),
            ExecEvent::Exited { code } => {
                return Ok((code, String::from_utf8_lossy(&stderr).into_owned()));
            }
            ExecEvent::Failed(fail) => bail!("guest exec failed: {fail:?}"),
            _ => {}
        }
    }
    bail!("guest exec ended without an exit code")
}
