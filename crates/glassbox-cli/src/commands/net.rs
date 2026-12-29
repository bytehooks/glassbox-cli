use std::path::Path;

use anyhow::{bail, Context, Result};
use glassbox_egress::{read_blocked_file, ControlClient, EgressMode, NetworkPolicy};

use crate::cli::NetArgs;
use crate::App;

pub async fn cmd_net(app: &App, args: NetArgs) -> Result<()> {
    let mut rec = app.store.resolve(&args.id)?;

    match args.action.as_str() {
        "blocked" => {
            let mut list = None;
            if !rec.control_sock.is_empty() {
                if let Ok(live) = ControlClient::new(&rec.control_sock).blocked().await {
                    list = Some(live);
                }
            }
            let list = list.unwrap_or_else(|| {
                if !rec.blocked_path.is_empty() {
                    read_blocked_file(Path::new(&rec.blocked_path)).unwrap_or_default()
                } else {
                    Vec::new()
                }
            });
            if args.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            if list.is_empty() {
                println!("No blocked connections recorded.");
                return Ok(());
            }
            println!(
                "{:<30} {:<26} {:<16} {:<6} REASON",
                "TIME", "HOST", "IP", "PORT"
            );
            for bc in list {
                println!(
                    "{:<30} {:<26} {:<16} {:<6} {}",
                    bc.t, bc.host, bc.ip, bc.port, bc.reason
                );
            }
            Ok(())
        }
        "show" => {
            let mut pol = rec.network.clone().unwrap_or_default();
            if !rec.control_sock.is_empty() {
                if let Ok(live) = ControlClient::new(&rec.control_sock).get_policy().await {
                    pol = live;
                }
            }
            println!("{}", serde_json::to_string_pretty(&pol)?);
            Ok(())
        }
        action => {
            let mut next = rec.network.clone().unwrap_or_default();
            match action {
                "public" => {
                    next.egress = EgressMode::Public;
                    next.allow.clear();
                }
                "none" => {
                    next.egress = EgressMode::None;
                    next.allow.clear();
                }
                "allowlist" => {
                    if args.hosts.is_empty() {
                        bail!("allowlist requires at least one host, wildcard, IP, or CIDR");
                    }
                    next.egress = EgressMode::Allowlist;
                    next.allow = split_hosts(&args.hosts);
                }
                "deny" => {
                    if args.hosts.is_empty() {
                        bail!("deny requires at least one host, wildcard, IP, or CIDR");
                    }
                    next.deny.extend(split_hosts(&args.hosts));
                }
                other => bail!(
                    "unknown net action {other:?} (expected show, allowlist, public, none, deny, or blocked)"
                ),
            }
            next.validate()?;
            if !rec.status.is_live() || rec.control_sock.is_empty() {
                bail!(
                    "{} is {}; egress rules apply only to a running sandbox",
                    rec.id,
                    rec.status
                );
            }
            // The proxy holds the rules: only what it accepted is saved and reported.
            let updated: NetworkPolicy = ControlClient::new(&rec.control_sock)
                .update_policy(&next)
                .await
                .with_context(|| format!("apply egress rules to {}'s proxy", rec.id))?;

            rec.network = Some(updated.clone());
            app.store.save(&rec)?;
            // A fork and its source share one proxy, so they share the change.
            let mut shared = Vec::new();
            for mut other in app.store.family_members(&rec)? {
                other.network = Some(updated.clone());
                app.store.save(&other)?;
                if other.status.is_live() {
                    shared.push(other.id);
                }
            }

            if args.json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "updated egress for {}: mode={} allow={:?} deny={:?}",
                    rec.id, updated.egress, updated.allow, updated.deny
                );
                if !shared.is_empty() {
                    println!("also applies to {} (same egress proxy)", shared.join(", "));
                }
            }
            Ok(())
        }
    }
}

fn split_hosts(raw: &[String]) -> Vec<String> {
    raw.iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
