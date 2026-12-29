use anyhow::Result;

use crate::cli::InstallArgs;
use crate::installer::{doctor, install_all, InstallOptions};
use crate::App;

pub fn cmd_doctor(app: &App, json: bool) -> Result<i32> {
    let checks = doctor(&app.paths);
    let has_fail = checks.iter().any(|c| c.status == "fail");

    if json {
        println!("{}", serde_json::to_string_pretty(&checks)?);
        return Ok(if has_fail { 1 } else { 0 });
    }

    println!("GlassBox environment check:");
    for c in &checks {
        let tag = match c.status {
            "warn" => "[WARN]",
            "fail" => "[FAIL]",
            _ => "[ OK ]",
        };
        println!("  {tag} {:<22} {}", c.name, c.detail);
        if !c.fix_hint.is_empty() {
            println!("         fix: {}", c.fix_hint);
        }
    }

    Ok(if has_fail { 1 } else { 0 })
}

pub async fn cmd_install(app: &App, args: InstallArgs) -> Result<()> {
    install_all(
        &app.paths,
        &InstallOptions {
            force: args.force,
            skip_msb: args.skip_msb,
            skip_kernel: args.skip_kernel,
            skip_toolkit: args.skip_toolkit,
            local_toolkit: args.toolkit_dir,
            local_msb: args.msb_binary,
            local_kernel: args.kernel_file,
        },
    )
    .await
}
