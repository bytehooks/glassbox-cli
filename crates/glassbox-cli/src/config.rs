//! Pinned runtime versions, SHA-256 checksums, and local paths for GlassBox CLI.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::{Context, Result};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// Pinned companion runtime artifacts for Linux x86_64.
// The microsandbox Rust crate drives a host runtime binary (`msb`, via MSB_PATH) and loads
// libkrunfw by exact versioned filename (MSB_LIBKRUNFW_PATH).
//
// The runtime is the GlassBox build of msb: upstream 0.8.7 (the crate version below) plus
// agentd's trusted boot hook, from github.com/bytehooks/microsandbox. Stock msb boots
// sandboxes too, but without the hook there is no activity capture and no --read-only.
pub const MSB_CRATE_VERSION: &str = "0.8.7";
pub const MSB_VERSION: &str = "v0.8.7-glassbox.1";
pub const MSB_URL: &str =
    "https://github.com/bytehooks/microsandbox/releases/download/v0.8.7-glassbox.1/msb-linux-x86_64";
/// Pinned here, not fetched from the release, so a swapped release asset is refused.
pub const MSB_SHA256: &str = "d44a83eaced99c673cd17aca9aa4a7cfe5343ea46242c2eec9ba4c081dc86092";

// observe.2 = upstream d741a9f (TCP socket diag, which msb 0.8.7 needs to restore forks)
// + the eBPF observability options. observe.1 lacked socket diag: forks failed on it.
pub const LIBKRUNFW_VERSION: &str = "v5.6.1-observe.2";
pub const LIBKRUNFW_FILENAME: &str = "libkrunfw.so.5.6.1";
pub const LIBKRUNFW_ABI: &str = "5";
pub const LIBKRUNFW_URL: &str =
    "https://github.com/bytehooks/libkrunfw/releases/download/v5.6.1-observe.2/libkrunfw.so.5.6.1";
/// Pinned here, not fetched from the release, so a swapped release asset is refused.
pub const LIBKRUNFW_SHA256: &str =
    "862512f2721e008ed251fed4267af5d289eb56acad62f6f0c2e7db729fb99888";

pub const TOOLKIT_VERSION: &str = "v0.1.0";
pub const TOOLKIT_ASSET_NAME: &str = "glassbox-toolkit-linux-amd64.tar.gz";
pub const TOOLKIT_URL: &str =
    "https://github.com/bytehooks/glassbox-cli/releases/download/v0.1.0/glassbox-toolkit-linux-amd64.tar.gz";
/// Pinned SHA-256 of the toolkit release asset. `None` until that release is published:
/// `glassbox install` then refuses to download it and asks for a local build.
pub const TOOLKIT_SHA256: Option<&str> = None;

/// Where the family's boot dir is mounted, read-only. The GlassBox msb's agentd runs
/// `<it>/hook boot` at boot only from this path, and only when it is a host mount.
pub const GUEST_BOOT_DIR: &str = "/.msb-boot";
pub const GUEST_HOOK_PATH: &str = "/.msb-boot/hook";
/// The family's capture dir; each member's tracers write to `<it>/<sandbox id>`.
pub const GUEST_CAPTURE_DIR: &str = "/.glassbox-capture";

/// Local cache and state directories under `$GLASSBOX_HOME` or `~/.glassbox`.
#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
}

impl Paths {
    pub fn resolve() -> Result<Self> {
        if let Ok(env) = std::env::var("GLASSBOX_HOME") {
            if !env.trim().is_empty() {
                return Ok(Self {
                    home: PathBuf::from(env),
                });
            }
        }
        let user_home = std::env::var("HOME")
            .map(PathBuf::from)
            .context("could not determine HOME directory")?;
        Ok(Self {
            home: user_home.join(".glassbox"),
        })
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.home.join("bin")
    }
    pub fn lib_dir(&self) -> PathBuf {
        self.home.join("lib")
    }
    pub fn toolkit_dir(&self) -> PathBuf {
        self.home.join("toolkit")
    }
    pub fn sandboxes_dir(&self) -> PathBuf {
        self.home.join("sandboxes")
    }
    /// One dir per sandbox family (a sandbox and its forks): their shared egress
    /// proxy and the capture mount their activity is written to.
    pub fn families_dir(&self) -> PathBuf {
        self.home.join("families")
    }
    pub fn last_file(&self) -> PathBuf {
        self.home.join("last")
    }
    pub fn msb_binary(&self) -> PathBuf {
        self.bin_dir().join("msb")
    }
    /// Present when `msb` was installed from a local build: holds the source path.
    pub fn msb_source_file(&self) -> PathBuf {
        self.bin_dir().join("msb.source")
    }
    pub fn libkrunfw_path(&self) -> PathBuf {
        self.lib_dir().join(LIBKRUNFW_FILENAME)
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for d in [
            self.home.clone(),
            self.bin_dir(),
            self.lib_dir(),
            self.toolkit_dir(),
            self.sandboxes_dir(),
            self.families_dir(),
        ] {
            std::fs::create_dir_all(&d)?;
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}
