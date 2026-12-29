mod cli;
mod commands;
mod config;
mod installer;
mod proxy_daemon;
mod state;
mod vm;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Commands};
use crate::config::{Paths, LIBKRUNFW_VERSION, MSB_CRATE_VERSION, MSB_VERSION, VERSION};
use crate::state::Store;
use crate::vm::VmRuntime;

pub struct App {
    pub paths: Paths,
    pub store: Store,
}

impl App {
    fn new() -> anyhow::Result<Self> {
        let paths = Paths::resolve()?;
        let store = Store::new(paths.clone());
        Ok(Self { paths, store })
    }

    pub fn runtime(&self) -> VmRuntime {
        VmRuntime {
            toolkit_dir: installer::resolve_toolkit_dir(&self.paths),
        }
    }
}

/// Points the microsandbox runtime at the GlassBox `msb` and the observability kernel
/// (it loads libkrunfw by exact versioned filename). Runs before the Tokio runtime
/// starts: changing the environment is only sound while the process is single-threaded.
fn set_runtime_env() {
    let Ok(paths) = Paths::resolve() else {
        return;
    };
    if std::env::var_os("MSB_PATH").is_none() {
        if let Some(msb) = installer::resolve_msb_binary(&paths) {
            std::env::set_var("MSB_PATH", msb);
        }
    }
    if let Some(lib) = installer::resolve_libkrunfw_path(&paths) {
        std::env::set_var("MSB_LIBKRUNFW_PATH", lib);
    }
}

fn main() -> ExitCode {
    // Exit quietly when stdout is closed early (`glassbox ls | head`), like other CLIs.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    set_runtime_env();
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(run(cli)),
        Err(e) => {
            eprintln!("error: start async runtime: {e}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> ExitCode {
    if let Commands::Version = cli.command {
        println!(
            "glassbox {VERSION} (msb={MSB_VERSION}, microsandbox crate={MSB_CRATE_VERSION}, libkrunfw={LIBKRUNFW_VERSION})"
        );
        return ExitCode::SUCCESS;
    }

    if let Commands::InternalProxy(args) = cli.command {
        return match proxy_daemon::run_proxy_daemon(
            args.info,
            args.sock,
            args.blocked,
            &args.policy,
        )
        .await
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e:#}");
                ExitCode::from(1)
            }
        };
    }

    let app = match App::new() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e:#}");
            return ExitCode::from(1);
        }
    };

    let result: anyhow::Result<i32> = match cli.command {
        Commands::Run(args) => commands::lifecycle::cmd_run(&app, args).await,
        Commands::Create(args) => commands::lifecycle::cmd_create(&app, args).await.map(|_| 0),
        Commands::Ls(args) => commands::lifecycle::cmd_ls(&app, args).map(|_| 0),
        Commands::Exec(args) => commands::lifecycle::cmd_exec(&app, args).await,
        Commands::Rm(args) => commands::lifecycle::cmd_rm(&app, args).await.map(|_| 0),
        Commands::Pause { id } => commands::lifecycle::cmd_pause(&app, &id, false)
            .await
            .map(|_| 0),
        Commands::Resume { id } => commands::lifecycle::cmd_pause(&app, &id, true)
            .await
            .map(|_| 0),
        Commands::Fork(args) => commands::lifecycle::cmd_fork(&app, args).await.map(|_| 0),
        Commands::Net(args) => commands::net::cmd_net(&app, args).await.map(|_| 0),
        Commands::Activity(args) => commands::activity::cmd_activity(&app, args)
            .await
            .map(|_| 0),
        Commands::Doctor { json } => commands::doctor::cmd_doctor(&app, json),
        Commands::Install(args) => commands::doctor::cmd_install(&app, args).await.map(|_| 0),
        Commands::Version | Commands::InternalProxy(_) => unreachable!(),
    };

    match result {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}
