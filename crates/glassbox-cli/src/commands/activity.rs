use std::collections::HashMap;
use std::path::Path;

use anyhow::Result;
use glassbox_activity::{parse_dir, Activity, ParseOptions};
use glassbox_otel::{convert, send_http, write_file, Metadata};

use crate::cli::ActivityArgs;
use crate::state::SandboxStatus;
use crate::App;

pub async fn cmd_activity(app: &App, args: ActivityArgs) -> Result<()> {
    let rec = app.store.resolve(&args.id)?;
    if rec.status == SandboxStatus::Running && rec.capture_mounted {
        if let Err(e) = app.runtime().flush_capture(&rec.msb_name).await {
            eprintln!("warn: could not flush the guest's capture files, recent events may be missing: {e:#}");
        }
    }
    let act = parse_dir(
        Path::new(&rec.capture_dir),
        &ParseOptions {
            enabled: rec.capture,
            live: rec.status == SandboxStatus::Running,
            include_noise_paths: args.include_noise,
        },
    )?;

    let meta = Metadata {
        sandbox_id: rec.id.clone(),
        sandbox_name: rec.msb_name.clone(),
        image: rec.image.clone(),
        service_name: "glassbox".to_string(),
    };

    if let Some(ref endpoint) = args.otel_endpoint {
        let headers = parse_otel_headers();
        send_http(endpoint, &act, &meta, &headers).await?;
        println!("exported OTLP trace for {} to {endpoint}", rec.id);
        if args.otlp.is_none() && !args.json {
            return Ok(());
        }
    }

    if let Some(ref path) = args.otlp {
        if path == "-" {
            println!("{}", serde_json::to_string_pretty(&convert(&act, &meta))?);
        } else {
            write_file(Path::new(path), &act, &meta)?;
            println!("wrote OTLP trace for {} to {path}", rec.id);
        }
        if !args.json {
            return Ok(());
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&act)?);
        return Ok(());
    }

    print_summary(&rec.id, &rec.image, &act);
    Ok(())
}

fn print_summary(id: &str, image: &str, act: &Activity) {
    println!("Sandbox: {id} ({image})");
    if !act.enabled || !act.available {
        println!("Status:  {}", act.message);
        return;
    }
    println!(
        "Summary: {} processes ({} failed) | {} files changed, {} read | {} connections | {} HTTP ({} LLM, {} in / {} out tokens)",
        act.stats.processes,
        act.stats.failed,
        act.stats.files_changed,
        act.stats.files_read,
        act.stats.connections,
        act.stats.http_calls,
        act.stats.llm_calls,
        act.stats.input_tokens,
        act.stats.output_tokens,
    );

    if !act.processes.is_empty() {
        println!("\nProcesses:");
        println!("  {:<8} {:<6} {:<9} COMMAND", "PID", "EXIT", "DUR(ms)");
        for p in &act.processes {
            let exit = p
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".into());
            let dur = p
                .duration_ms
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".into());
            println!("  {:<8} {:<6} {:<9} {}", p.pid, exit, dur, p.command);
        }
    }

    if !act.files.is_empty() {
        println!("\nFiles:");
        println!(
            "  {:<11} {:<7} {:<10} {:<12} PATH",
            "OP", "COUNT", "BYTES", "COMM"
        );
        for f in &act.files {
            println!(
                "  {:<11} {:<7} {:<10} {:<12} {}",
                f.op, f.count, f.bytes, f.comm, f.path
            );
        }
    }

    if !act.network.is_empty() {
        println!("\nNetwork:");
        println!("  {:<9} {:<26} {:<7} COMM", "KIND", "DEST", "COUNT");
        for c in &act.network {
            println!("  {:<9} {:<26} {:<7} {}", c.kind, c.dest, c.count, c.comm);
        }
    }

    if !act.http.is_empty() {
        println!("\nHTTP / LLM Calls:");
        println!(
            "  {:<7} {:<7} {:<24} {:<24} LLM",
            "METHOD", "STATUS", "HOST", "PATH"
        );
        for h in &act.http {
            let llm = match &h.llm {
                Some(l) => format!(
                    "{}/{} ({} in, {} out)",
                    l.provider, l.model, l.input_tokens, l.output_tokens
                ),
                None => "-".into(),
            };
            println!(
                "  {:<7} {:<7} {:<24} {:<24} {}",
                h.method, h.status, h.host, h.path, llm
            );
        }
    }
}

fn parse_otel_headers() -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(raw) = std::env::var("OTEL_EXPORTER_OTLP_HEADERS") {
        for pair in raw.split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                let k = k.trim();
                if !k.is_empty() {
                    map.insert(k.to_string(), v.trim().to_string());
                }
            }
        }
    }
    map
}
