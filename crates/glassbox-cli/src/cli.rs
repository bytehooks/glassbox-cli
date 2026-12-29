use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "glassbox",
    about = "Local microVM sandboxes with egress controls and eBPF activity capture",
    version = crate::config::VERSION
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Create a sandbox, run a command, stream output, keep activity
    Run(RunArgs),
    /// Create and boot a long-lived sandbox
    Create(CreateArgs),
    /// List local sandboxes
    #[command(visible_alias = "list")]
    Ls(LsArgs),
    /// Run a command inside a running sandbox
    Exec(ExecArgs),
    /// Stop and remove one or more sandboxes
    #[command(visible_alias = "remove")]
    Rm(RmArgs),
    /// Suspend a running sandbox keeping its memory and processes
    Pause {
        /// Sandbox ID, name, or `last`
        id: String,
    },
    /// Resume a paused sandbox
    Resume {
        /// Sandbox ID, name, or `last`
        id: String,
    },
    /// Copy a running or paused sandbox with its memory and processes (the copy shares
    /// the source's egress rules)
    Fork(ForkArgs),
    /// Inspect or update egress rules live, or list blocked connections
    Net(NetArgs),
    /// Show processes, files, connections, HTTPS & LLM calls, or export OTLP
    Activity(ActivityArgs),
    /// Check KVM, microsandbox runtime, observability kernel, and capture toolkit
    Doctor {
        /// Output check results as JSON
        #[arg(long)]
        json: bool,
    },
    /// Download, SHA-256 verify, and cache the msb runtime and observability kernel;
    /// install the capture toolkit from a local build (--toolkit-dir)
    Install(InstallArgs),
    /// Print version and pinned runtime components
    Version,
    /// Internal detached per-sandbox egress proxy daemon
    #[command(name = "__proxy", hide = true)]
    InternalProxy(InternalProxyArgs),
}

#[derive(Debug, Clone, Args)]
pub struct SharedCreateArgs {
    /// Optional human-friendly sandbox name
    #[arg(long)]
    pub name: Option<String>,
    /// Egress policy: public, none, or allowlist:<host1,host2,...>
    #[arg(long, default_value = "public")]
    pub net: String,
    /// Deny a host, wildcard, IP, or CIDR (repeatable)
    #[arg(long = "net-deny")]
    pub net_deny: Vec<String>,
    /// Mount a guest path read-only (repeatable)
    #[arg(long = "read-only")]
    pub read_only: Vec<String>,
    /// Remove/hide a guest path before boot (repeatable)
    #[arg(long = "hidden")]
    pub hidden: Vec<String>,
    /// Virtual CPUs (1-8)
    #[arg(long, default_value_t = 1)]
    pub cpus: u8,
    /// Memory limit (e.g. 512, 512M, 2G)
    #[arg(long, default_value = "512M")]
    pub memory: String,
    /// Environment variable KEY=VALUE (repeatable)
    #[arg(long)]
    pub env: Vec<String>,
    /// Working directory inside the sandbox
    #[arg(long)]
    pub workdir: Option<String>,
    /// Record activity (processes, files, network, HTTPS & LLM calls); on by default,
    /// pass --capture=false to disable
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub capture: bool,
    /// Run workload as root inside the microVM
    #[arg(long = "run-as-root")]
    pub run_as_root: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[command(flatten)]
    pub create: SharedCreateArgs,
    /// Keep the sandbox running after the command exits
    #[arg(long)]
    pub keep: bool,
    /// Command execution timeout in seconds
    #[arg(long)]
    pub timeout: Option<u64>,
    /// OCI image reference (e.g. python:3.12-slim)
    pub image: String,
    /// Command to run inside the sandbox (after `--`)
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    #[command(flatten)]
    pub create: SharedCreateArgs,
    /// Output sandbox metadata as JSON
    #[arg(long)]
    pub json: bool,
    /// OCI image reference (e.g. python:3.12-slim)
    pub image: String,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    /// Output JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    /// Sandbox ID, name, or `last`
    pub id: String,
    /// Working directory inside the sandbox
    #[arg(long)]
    pub workdir: Option<String>,
    /// Guest user override
    #[arg(long)]
    pub user: Option<String>,
    /// Execution timeout in seconds
    #[arg(long)]
    pub timeout: Option<u64>,
    /// Extra environment variable KEY=VALUE (repeatable)
    #[arg(long)]
    pub env: Vec<String>,
    /// Command to run inside the sandbox (after `--`)
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct RmArgs {
    /// Stop and remove VM but retain local activity logs
    #[arg(long = "keep-activity")]
    pub keep_activity: bool,
    /// Sandbox IDs, names, or `last`
    #[arg(required = true)]
    pub ids: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ForkArgs {
    /// Source sandbox ID, name, or `last`
    pub id: String,
    /// Optional name for the forked sandbox
    #[arg(long)]
    pub name: Option<String>,
    /// Output forked sandbox metadata as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct NetArgs {
    /// Sandbox ID, name, or `last`
    pub id: String,
    /// Action: show, allowlist, public, none, deny, or blocked
    pub action: String,
    /// Hosts, wildcards, IPs, or CIDRs (for allowlist/deny)
    pub hosts: Vec<String>,
    /// Output JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ActivityArgs {
    /// Sandbox ID, name, or `last`
    pub id: String,
    /// Print platform-compatible Activity JSON
    #[arg(long)]
    pub json: bool,
    /// Export Activity as an OpenTelemetry OTLP/JSON trace file (use '-' for stdout)
    #[arg(long)]
    pub otlp: Option<String>,
    /// Send Activity to an OTLP/HTTP collector endpoint (e.g. http://localhost:4318)
    #[arg(long = "otel-endpoint")]
    pub otel_endpoint: Option<String>,
    /// Include noisy system library / /proc file opens
    #[arg(long = "include-noise")]
    pub include_noise: bool,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Re-download and overwrite cached components
    #[arg(long)]
    pub force: bool,
    /// Skip downloading the GlassBox msb host runtime
    #[arg(long = "skip-msb")]
    pub skip_msb: bool,
    /// Skip downloading libkrunfw observability kernel
    #[arg(long = "skip-kernel")]
    pub skip_kernel: bool,
    /// Skip downloading capture toolkit
    #[arg(long = "skip-toolkit")]
    pub skip_toolkit: bool,
    /// Install capture toolkit from a local build directory
    #[arg(long = "toolkit-dir")]
    pub toolkit_dir: Option<PathBuf>,
    /// Install a local build of the GlassBox msb (`make msb` writes msb/out/msb)
    #[arg(long = "msb-binary")]
    pub msb_binary: Option<PathBuf>,
    /// Install a local guest kernel build (`make kernel` writes kernel/out/libkrunfw.so.5.6.1)
    #[arg(long = "kernel-file")]
    pub kernel_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct InternalProxyArgs {
    #[arg(long)]
    pub info: Option<PathBuf>,
    #[arg(long)]
    pub sock: Option<PathBuf>,
    #[arg(long)]
    pub blocked: Option<PathBuf>,
    #[arg(long, default_value = r#"{"egress":"public"}"#)]
    pub policy: String,
}
