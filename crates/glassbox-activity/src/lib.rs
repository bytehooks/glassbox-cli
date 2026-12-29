//! Parses AgentSight eBPF NDJSON logs (`process.jsonl` and `sslsniff.jsonl`)
//! into the platform-compatible GlassBox Activity JSON schema.

pub mod parser;
pub mod types;

pub use parser::{parse_dir, parse_readers, ParseOptions, PROCESS_LOG_FILE, SSLSNIFF_LOG_FILE};
pub use types::{
    Activity, ActivityConnection, ActivityFile, ActivityHttp, ActivityLlm, ActivityProcess,
    ActivityStats,
};
