//! Downloads, SHA-256 verifies, and caches runtime assets (the GlassBox `msb` host
//! runtime, the observability guest kernel `libkrunfw.so.5.6.1`, the capture toolkit),
//! or installs local builds of them, and powers `glassbox doctor`.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use flate2::read::GzDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::config::{
    Paths, LIBKRUNFW_ABI, LIBKRUNFW_FILENAME, LIBKRUNFW_SHA256, LIBKRUNFW_URL, LIBKRUNFW_VERSION,
    MSB_SHA256, MSB_URL, MSB_VERSION, TOOLKIT_ASSET_NAME, TOOLKIT_SHA256, TOOLKIT_URL,
    TOOLKIT_VERSION,
};

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub status: &'static str, // "ok", "warn", "fail"
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix_hint: String,
}

pub fn doctor(paths: &Paths) -> Vec<CheckResult> {
    let mut checks = Vec::new();

    // 1. Platform
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        checks.push(CheckResult {
            name: "Platform".into(),
            status: "ok",
            detail: "linux/amd64".into(),
            fix_hint: String::new(),
        });
    } else {
        checks.push(CheckResult {
            name: "Platform".into(),
            status: "fail",
            detail: format!(
                "{}/{} (first release targets linux/amd64 with KVM)",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            fix_hint: "Run on a Linux x86_64 host with KVM enabled.".into(),
        });
    }

    // 2. Host kernel
    match std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(rel) => checks.push(CheckResult {
            name: "Host kernel".into(),
            status: "ok",
            detail: rel.trim().to_string(),
            fix_hint: String::new(),
        }),
        Err(_) => checks.push(CheckResult {
            name: "Host kernel".into(),
            status: "warn",
            detail: "could not determine kernel release".into(),
            fix_hint: String::new(),
        }),
    }

    // 3. KVM
    checks.push(check_kvm());

    // 4. microsandbox Rust crate + host VMM runtime
    checks.push(check_msb_runtime(paths));

    // 5. Observability guest kernel
    checks.push(check_libkrunfw(paths));

    // 6. Capture toolkit
    checks.push(check_toolkit(paths));

    checks
}

fn check_kvm() -> CheckResult {
    let kvm = Path::new("/dev/kvm");
    let meta = match std::fs::metadata(kvm) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CheckResult {
                name: "KVM (/dev/kvm)".into(),
                status: "fail",
                detail: "/dev/kvm not found (virtualization disabled or nested KVM unavailable)"
                    .into(),
                fix_hint: "Enable VT-x/AMD-V and load kvm_intel or kvm_amd: sudo modprobe kvm"
                    .into(),
            };
        }
        Err(e) => {
            return CheckResult {
                name: "KVM (/dev/kvm)".into(),
                status: "fail",
                detail: e.to_string(),
                fix_hint: "Ensure /dev/kvm is accessible by your user.".into(),
            };
        }
    };
    if !meta.file_type().is_char_device() {
        return CheckResult {
            name: "KVM (/dev/kvm)".into(),
            status: "fail",
            detail: "/dev/kvm is not a character device".into(),
            fix_hint: "Check host KVM kernel modules.".into(),
        };
    }
    match OpenOptions::new().read(true).write(true).open(kvm) {
        Ok(_) => CheckResult {
            name: "KVM (/dev/kvm)".into(),
            status: "ok",
            detail: "/dev/kvm readable and writable (no root needed)".into(),
            fix_hint: String::new(),
        },
        Err(e) => {
            let user = std::env::var("USER").unwrap_or_else(|_| "$USER".into());
            CheckResult {
                name: "KVM (/dev/kvm)".into(),
                status: "fail",
                detail: format!("exists but not readable/writable: {e}"),
                fix_hint: format!(
                    "Add your user to the kvm group and re-login: sudo usermod -aG kvm {user} && newgrp kvm"
                ),
            }
        }
    }
}

fn check_msb_runtime(paths: &Paths) -> CheckResult {
    let name = "msb runtime".to_string();
    let Some(bin) = resolve_msb_binary(paths) else {
        return CheckResult {
            name,
            status: "fail",
            detail: format!("the GlassBox msb ({MSB_VERSION}) is not installed"),
            fix_hint: "Run `glassbox install`, or build it with `make msb` and run `glassbox install --msb-binary msb/out/msb`".into(),
        };
    };
    let pinned = file_sha256(&bin)
        .map(|d| d.eq_ignore_ascii_case(MSB_SHA256))
        .unwrap_or(false);
    if pinned {
        return CheckResult {
            name,
            status: "ok",
            detail: format!(
                "GlassBox msb {MSB_VERSION}, SHA-256 verified ({})",
                bin.display()
            ),
            fix_hint: String::new(),
        };
    }
    if bin == paths.msb_binary() {
        if let Ok(src) = std::fs::read_to_string(paths.msb_source_file()) {
            return CheckResult {
                name,
                status: "ok",
                detail: format!(
                    "local build from {} ({}); each boot checks that it runs the boot hook",
                    src.trim(),
                    bin.display()
                ),
                fix_hint: String::new(),
            };
        }
    }
    CheckResult {
        name,
        status: "warn",
        detail: format!(
            "{} is not the GlassBox msb {MSB_VERSION}; a stock msb boots sandboxes but has no boot hook, so capture and --read-only fail",
            bin.display()
        ),
        fix_hint: "Run `glassbox install --force`, or `make msb` then `glassbox install --msb-binary msb/out/msb`".into(),
    }
}

fn check_libkrunfw(paths: &Paths) -> CheckResult {
    match resolve_libkrunfw_path(paths) {
        Some(p) => {
            let mib = std::fs::metadata(&p)
                .map(|m| m.len() as f64 / (1024.0 * 1024.0))
                .unwrap_or(0.0);
            CheckResult {
                name: "Observability kernel".into(),
                status: "ok",
                detail: format!("{} ({mib:.1} MiB)", p.display()),
                fix_hint: String::new(),
            }
        }
        None => CheckResult {
            name: "Observability kernel".into(),
            status: "fail",
            detail: format!("{LIBKRUNFW_FILENAME} ({LIBKRUNFW_VERSION}) not cached"),
            fix_hint: "Run `glassbox install`, or build it with `make kernel` and run `glassbox install --kernel-file kernel/out/libkrunfw.so.5.6.1`".into(),
        },
    }
}

fn check_toolkit(paths: &Paths) -> CheckResult {
    let dir = std::env::var("GLASSBOX_TOOLKIT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| paths.toolkit_dir());
    if !dir.is_dir()
        || std::fs::read_dir(&dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(true)
    {
        return CheckResult {
            name: "Capture toolkit".into(),
            status: "warn",
            detail: "eBPF tracers and boot hook (process, sslsniff, busybox, hook) not installed; capture and --read-only are unavailable".into(),
            fix_hint: "Build it with `make toolkit`, then `glassbox install --toolkit-dir toolkit/out`".into(),
        };
    }
    let missing: Vec<&str> = TOOLKIT_FILES
        .into_iter()
        .filter(|f| !is_executable(&dir.join(f)))
        .collect();
    if !missing.is_empty() {
        return CheckResult {
            name: "Capture toolkit".into(),
            status: "warn",
            detail: format!(
                "incomplete in {} (missing: {})",
                dir.display(),
                missing.join(", ")
            ),
            fix_hint:
                "Rebuild with `make toolkit`, then `glassbox install --toolkit-dir toolkit/out`"
                    .into(),
        };
    }
    CheckResult {
        name: "Capture toolkit".into(),
        status: "ok",
        detail: format!("process, sslsniff, busybox, hook ready ({})", dir.display()),
        fix_hint: String::new(),
    }
}

pub fn resolve_msb_binary(paths: &Paths) -> Option<PathBuf> {
    if let Ok(env) = std::env::var("MSB_BINARY_PATH") {
        let p = PathBuf::from(env);
        if is_executable(&p) {
            return Some(p);
        }
    }
    let cached = paths.msb_binary();
    if is_executable(&cached) {
        return Some(cached);
    }
    if let Ok(home) = std::env::var("HOME") {
        let msb_home = PathBuf::from(home).join(".microsandbox/bin/msb");
        if is_executable(&msb_home) {
            return Some(msb_home);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("msb");
            if is_executable(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

pub fn resolve_libkrunfw_path(paths: &Paths) -> Option<PathBuf> {
    if let Ok(env) = std::env::var("MSB_LIBKRUNFW_PATH") {
        let p = PathBuf::from(env);
        if p.is_file() {
            return Some(p);
        }
    }
    let cached = paths.libkrunfw_path();
    cached.is_file().then_some(cached)
}

/// Files a usable capture toolkit holds. `hook` is the guest boot hook.
pub const TOOLKIT_FILES: [&str; 4] = ["hook", "busybox", "process", "sslsniff"];

/// The toolkit dir, only when it holds every file of [`TOOLKIT_FILES`].
pub fn resolve_toolkit_dir(paths: &Paths) -> Option<PathBuf> {
    let complete = |d: &Path| TOOLKIT_FILES.iter().all(|f| is_executable(&d.join(f)));
    if let Ok(env) = std::env::var("GLASSBOX_TOOLKIT_DIR") {
        let p = PathBuf::from(env);
        if complete(&p) {
            return Some(p);
        }
    }
    let dir = paths.toolkit_dir();
    complete(&dir).then_some(dir)
}

#[derive(Debug, Default)]
pub struct InstallOptions {
    pub force: bool,
    pub skip_msb: bool,
    pub skip_kernel: bool,
    pub skip_toolkit: bool,
    pub local_toolkit: Option<PathBuf>,
    pub local_msb: Option<PathBuf>,
    pub local_kernel: Option<PathBuf>,
}

pub async fn install_all(paths: &Paths, opts: &InstallOptions) -> Result<()> {
    paths.ensure_dirs()?;

    if let Some(ref local) = opts.local_msb {
        install_local_msb(paths, local)?;
    } else if !opts.skip_msb {
        install_msb(paths, opts.force).await?;
    }
    if let Some(ref local) = opts.local_kernel {
        install_local_libkrunfw(paths, local)?;
    } else if !opts.skip_kernel {
        install_libkrunfw(paths, opts.force).await?;
    }
    if !opts.skip_toolkit {
        if let Some(ref local) = opts.local_toolkit {
            copy_local_toolkit(local, &paths.toolkit_dir())?;
        } else if let Err(e) = install_toolkit(paths, opts.force).await {
            eprintln!("warn: capture toolkit not installed: {e}");
        }
    }
    Ok(())
}

async fn install_msb(paths: &Paths, force: bool) -> Result<()> {
    let dst = paths.msb_binary();
    if !force
        && file_sha256(&dst)
            .map(|d| d.eq_ignore_ascii_case(MSB_SHA256))
            .unwrap_or(false)
    {
        println!("ok   msb {MSB_VERSION} already cached at {}", dst.display());
        return Ok(());
    }
    let tmp = paths.bin_dir().join("msb.part");
    println!("down msb {MSB_VERSION} ({MSB_URL})");
    download_and_verify(MSB_URL, &tmp, MSB_SHA256).await.map_err(|e| {
        e.context(
            "no GlassBox msb could be downloaded; build it with `make msb`, then run `glassbox install --msb-binary msb/out/msb`",
        )
    })?;
    println!("ok   msb SHA-256 verified ({})", &MSB_SHA256[..12]);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, &dst)?;
    let _ = std::fs::remove_file(paths.msb_source_file());
    // glassbox points the runtime at this binary through MSB_PATH (see main.rs), so a
    // different msb in ~/.microsandbox or on PATH is never picked up by mistake.
    println!("done msb runtime installed to {}", dst.display());
    Ok(())
}

/// Installs a local build of the GlassBox msb (`make msb`). Whether it runs the boot hook
/// can only be seen in a booted guest: every boot checks it (see `vm.rs`).
fn install_local_msb(paths: &Paths, src: &Path) -> Result<()> {
    if !is_executable(src) {
        bail!("{} is not an executable file", src.display());
    }
    let dst = paths.msb_binary();
    let tmp = paths.bin_dir().join("msb.part");
    std::fs::copy(src, &tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, &dst)?;
    let abs = std::fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
    std::fs::write(paths.msb_source_file(), format!("{}\n", abs.display()))?;
    println!(
        "done msb copied from {} to {}",
        src.display(),
        dst.display()
    );
    Ok(())
}

async fn install_libkrunfw(paths: &Paths, force: bool) -> Result<()> {
    let dst = paths.libkrunfw_path();
    if !force && dst.is_file() {
        println!(
            "ok   observability kernel already cached at {}",
            dst.display()
        );
        return Ok(());
    }
    let tmp = paths.lib_dir().join(format!("{LIBKRUNFW_FILENAME}.part"));
    println!("down libkrunfw {LIBKRUNFW_VERSION} ({LIBKRUNFW_URL})");
    download_and_verify(LIBKRUNFW_URL, &tmp, LIBKRUNFW_SHA256).await?;
    println!(
        "ok   libkrunfw SHA-256 verified ({})",
        &LIBKRUNFW_SHA256[..12]
    );
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, &dst)?;
    link_libkrunfw(paths);
    println!("done observability kernel installed to {}", dst.display());
    Ok(())
}

/// Installs a local libkrunfw build (`make kernel`). It must be libkrunfw 5.6.1 built with
/// the options in README.md ("Guest kernel"); a kernel without them boots, but capture
/// or fork then fails.
fn install_local_libkrunfw(paths: &Paths, src: &Path) -> Result<()> {
    if !src.is_file() {
        bail!("{} is not a file", src.display());
    }
    let dst = paths.libkrunfw_path();
    let tmp = paths.lib_dir().join(format!("{LIBKRUNFW_FILENAME}.part"));
    std::fs::copy(src, &tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, &dst)?;
    link_libkrunfw(paths);
    let pinned = file_sha256(&dst)
        .map(|d| d.eq_ignore_ascii_case(LIBKRUNFW_SHA256))
        .unwrap_or(false);
    println!(
        "done kernel copied from {} to {}{}",
        src.display(),
        dst.display(),
        if pinned {
            format!(" (same as {LIBKRUNFW_VERSION})")
        } else {
            String::new()
        }
    );
    Ok(())
}

fn link_libkrunfw(paths: &Paths) {
    let abi_link = paths
        .lib_dir()
        .join(format!("libkrunfw.so.{LIBKRUNFW_ABI}"));
    let _ = std::fs::remove_file(&abi_link);
    let _ = std::os::unix::fs::symlink(LIBKRUNFW_FILENAME, &abi_link);
    let base_link = paths.lib_dir().join("libkrunfw.so");
    let _ = std::fs::remove_file(&base_link);
    let _ = std::os::unix::fs::symlink(format!("libkrunfw.so.{LIBKRUNFW_ABI}"), &base_link);
}

async fn install_toolkit(paths: &Paths, force: bool) -> Result<()> {
    if !force && resolve_toolkit_dir(paths).as_deref() == Some(paths.toolkit_dir().as_path()) {
        println!(
            "ok   capture toolkit already cached at {}",
            paths.toolkit_dir().display()
        );
        return Ok(());
    }
    let Some(expected) = TOOLKIT_SHA256 else {
        bail!(
            "no toolkit {TOOLKIT_VERSION} release is pinned in this build; build it with `make toolkit`, then run `glassbox install --toolkit-dir toolkit/out`"
        );
    };
    let tmp = paths.home.join(format!("{TOOLKIT_ASSET_NAME}.part"));
    println!("down capture toolkit {TOOLKIT_VERSION} ({TOOLKIT_URL})");
    download_and_verify(TOOLKIT_URL, &tmp, expected).await?;
    extract_tar_gz_dir(&tmp, &paths.toolkit_dir())?;
    let _ = std::fs::remove_file(&tmp);
    println!(
        "done capture toolkit installed to {}",
        paths.toolkit_dir().display()
    );
    Ok(())
}

fn copy_local_toolkit(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    let missing: Vec<&str> = TOOLKIT_FILES
        .into_iter()
        .filter(|f| !is_executable(&src_dir.join(f)))
        .collect();
    if !missing.is_empty() {
        bail!(
            "{} is not a complete toolkit (missing: {}); build it with `make toolkit`",
            src_dir.display(),
            missing.join(", ")
        );
    }
    std::fs::create_dir_all(dst_dir)?;
    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            continue;
        }
        let dst = dst_dir.join(entry.file_name());
        // A new inode, never a rewrite: running sandboxes hard-link the old files.
        let _ = std::fs::remove_file(&dst);
        std::fs::copy(entry.path(), &dst)?;
        let perms = entry.metadata()?.permissions();
        std::fs::set_permissions(&dst, perms)?;
    }
    println!(
        "done capture toolkit copied from {} to {}",
        src_dir.display(),
        dst_dir.display()
    );
    Ok(())
}

/// Downloads `url` to `dst` only if its SHA-256 matches the pinned `expected_sha256`.
async fn download_and_verify(url: &str, dst: &Path, expected_sha256: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()?;
    let resp = client.get(url).send().await?.error_for_status()?;
    let bytes = resp.bytes().await?;

    let digest = hex::encode(Sha256::digest(&bytes));
    if !digest.eq_ignore_ascii_case(expected_sha256.trim()) {
        bail!("SHA-256 mismatch for {url}: got {digest}, want {expected_sha256}");
    }
    let mut f = File::create(dst)?;
    f.write_all(&bytes)?;
    Ok(())
}

fn extract_tar_gz_dir(tar_path: &Path, dst_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dst_dir)?;
    let f = File::open(tar_path)?;
    let mut archive = Archive::new(GzDecoder::new(f));
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.into_owned();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let dst = dst_dir.join(name);
        // A new inode, never a rewrite: running sandboxes hard-link the old files.
        let _ = std::fs::remove_file(&dst);
        entry.unpack(&dst)?;
    }
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}
