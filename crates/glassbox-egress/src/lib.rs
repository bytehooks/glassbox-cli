//! Host-side egress policy engine, SSRF/DNS-rebinding protection, and per-sandbox
//! HTTP & HTTP CONNECT proxy with live policy reload over a Unix control socket.

pub mod control;
pub mod policy;
pub mod proxy;
pub mod sniff;

pub use control::ControlClient;
pub use policy::{
    is_metadata_host, is_private_or_metadata_ip, BlockedConnection, EgressError, EgressMode,
    IpVerdict, Matcher, NetworkPolicy,
};
pub use proxy::{read_blocked_file, Proxy, ProxyHandle, ProxyOptions};
