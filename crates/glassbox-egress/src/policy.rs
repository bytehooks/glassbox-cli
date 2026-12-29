use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned while parsing or validating an egress [`NetworkPolicy`].
#[derive(Debug, Error)]
pub enum EgressError {
    #[error("invalid --net spec {0:?}: expected public, none, or allowlist:<host1,host2,...>")]
    InvalidSpec(String),
    #[error("invalid rule entry {entry:?}: {reason}")]
    InvalidRule { entry: String, reason: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("control protocol error: {0}")]
    Control(String),
}

/// Egress mode matching the GlassBox API wire format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressMode {
    /// Allows the public internet; private ranges and cloud metadata stay blocked.
    #[default]
    Public,
    /// Allows only hosts matching `allow` (and not `deny`).
    Allowlist,
    /// Refuses all outbound connections.
    None,
}

impl std::fmt::Display for EgressMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EgressMode::Public => write!(f, "public"),
            EgressMode::Allowlist => write!(f, "allowlist"),
            EgressMode::None => write!(f, "none"),
        }
    }
}

/// Egress rules enforced outside the microVM.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub egress: EgressMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
}

/// One outbound connection refused by the egress proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedConnection {
    pub t: String,
    pub ip: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    pub reason: String,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

impl NetworkPolicy {
    /// Parses a CLI `--net` spec (`public`, `none`, or `allowlist:a,*.b`) with optional deny entries.
    pub fn parse_spec(spec: &str, deny: &[String]) -> Result<Self, EgressError> {
        let s = spec.trim();
        let deny = clean_entries(deny);
        let policy = if s.is_empty() || s.eq_ignore_ascii_case("public") {
            Self {
                egress: EgressMode::Public,
                allow: Vec::new(),
                deny,
            }
        } else if s.eq_ignore_ascii_case("none") {
            Self {
                egress: EgressMode::None,
                allow: Vec::new(),
                deny,
            }
        } else if s.eq_ignore_ascii_case("allowlist") {
            Self {
                egress: EgressMode::Allowlist,
                allow: Vec::new(),
                deny,
            }
        } else if let Some(rest) = s.strip_prefix("allowlist:") {
            let allow = clean_entries(&[rest.to_string()]);
            Self {
                egress: EgressMode::Allowlist,
                allow,
                deny,
            }
        } else {
            return Err(EgressError::InvalidSpec(spec.to_string()));
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), EgressError> {
        for e in &self.allow {
            parse_rule(e)?;
        }
        for e in &self.deny {
            parse_rule(e)?;
        }
        Ok(())
    }
}

fn clean_entries(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        for part in item.split(',') {
            let entry = part.trim().to_ascii_lowercase();
            if !entry.is_empty() && seen.insert(entry.clone()) {
                out.push(entry);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
enum Rule {
    ExactHost(String),
    WildcardHost {
        raw: String,
        suffix: String,
    },
    Ip {
        raw: String,
        addr: IpAddr,
    },
    Cidr {
        raw: String,
        net: IpAddr,
        prefix_len: u8,
    },
}

impl Rule {
    fn raw(&self) -> &str {
        match self {
            Rule::ExactHost(h) => h,
            Rule::WildcardHost { raw, .. } => raw,
            Rule::Ip { raw, .. } => raw,
            Rule::Cidr { raw, .. } => raw,
        }
    }

    fn is_host(&self) -> bool {
        matches!(self, Rule::ExactHost(_) | Rule::WildcardHost { .. })
    }

    fn matches_host(&self, host: &str) -> bool {
        match self {
            Rule::ExactHost(h) => host == h,
            Rule::WildcardHost { suffix, .. } => {
                // *.pypi.org matches both sub.pypi.org and pypi.org itself.
                host == suffix || host.ends_with(&format!(".{suffix}"))
            }
            _ => false,
        }
    }

    fn matches_ip(&self, addr: IpAddr) -> bool {
        let addr = unmap_ip(addr);
        match *self {
            Rule::Ip { addr: target, .. } => addr == unmap_ip(target),
            Rule::Cidr {
                net, prefix_len, ..
            } => cidr_contains(net, prefix_len, addr),
            _ => false,
        }
    }
}

fn parse_rule(raw: &str) -> Result<Rule, EgressError> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err(EgressError::InvalidRule {
            entry: raw.to_string(),
            reason: "empty rule".into(),
        });
    }
    if let Some((ip_part, len_part)) = s.split_once('/') {
        let net = IpAddr::from_str(ip_part).map_err(|_| EgressError::InvalidRule {
            entry: raw.to_string(),
            reason: "invalid CIDR IP".into(),
        })?;
        let prefix_len: u8 = len_part.parse().map_err(|_| EgressError::InvalidRule {
            entry: raw.to_string(),
            reason: "invalid CIDR prefix length".into(),
        })?;
        let max = match net {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return Err(EgressError::InvalidRule {
                entry: raw.to_string(),
                reason: format!("CIDR prefix {prefix_len} exceeds {max}"),
            });
        }
        return Ok(Rule::Cidr {
            raw: s,
            net: unmap_ip(net),
            prefix_len,
        });
    }
    if let Ok(addr) = IpAddr::from_str(&s) {
        return Ok(Rule::Ip {
            raw: s,
            addr: unmap_ip(addr),
        });
    }
    let s = s.trim_end_matches('.').to_string();
    if let Some(suffix) = s.strip_prefix("*.") {
        if suffix.is_empty()
            || suffix.contains('*')
            || !suffix.contains('.')
            || !is_valid_host(suffix)
        {
            return Err(EgressError::InvalidRule {
                entry: raw.to_string(),
                reason: "wildcard must be at least two labels, e.g. *.example.com".into(),
            });
        }
        return Ok(Rule::WildcardHost {
            raw: format!("*.{suffix}"),
            suffix: suffix.to_string(),
        });
    }
    if s.contains('*') || !is_valid_host(&s) {
        return Err(EgressError::InvalidRule {
            entry: raw.to_string(),
            reason: "invalid hostname".into(),
        });
    }
    Ok(Rule::ExactHost(s))
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for lbl in host.split('.') {
        if lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-') {
            return false;
        }
        if !lbl
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

/// Result of [`Matcher::by_ip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpVerdict {
    Allow,
    Deny(String),
    NeedHost,
}

/// Compiled immutable egress matcher.
#[derive(Debug, Clone)]
pub struct Matcher {
    policy: NetworkPolicy,
    allow: Vec<Rule>,
    deny: Vec<Rule>,
}

impl Matcher {
    pub fn compile(policy: &NetworkPolicy) -> Result<Self, EgressError> {
        let allow = policy
            .allow
            .iter()
            .map(|r| parse_rule(r))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = policy
            .deny
            .iter()
            .map(|r| parse_rule(r))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            policy: policy.clone(),
            allow,
            deny,
        })
    }

    pub fn policy(&self) -> &NetworkPolicy {
        &self.policy
    }

    /// Evaluates a requested host (hostname or IP literal) prior to DNS lookup.
    pub fn evaluate_host(&self, host: &str) -> Result<(), String> {
        let h = normalize_host(host);
        if h.is_empty() {
            return Err("empty host".into());
        }
        if self.policy.egress == EgressMode::None {
            return Err("egress disabled".into());
        }

        if let Ok(addr) = IpAddr::from_str(&h) {
            let addr = unmap_ip(addr);
            for r in &self.deny {
                if r.matches_ip(addr) {
                    return Err(format!("denied by rule: {}", r.raw()));
                }
            }
            if self.policy.egress == EgressMode::Allowlist {
                if self.allow.iter().any(|r| r.matches_ip(addr)) {
                    return Ok(());
                }
                return Err("ip not in allowlist".into());
            }
            if is_private_or_metadata_ip(addr) {
                return Err("private or metadata address blocked".into());
            }
            return Ok(());
        }

        for r in &self.deny {
            if r.matches_host(&h) {
                return Err(format!("denied by rule: {}", r.raw()));
            }
        }
        if is_metadata_host(&h) {
            return Err("cloud metadata or local host blocked".into());
        }
        if self.policy.egress == EgressMode::Allowlist {
            if self.allow.iter().any(|r| r.matches_host(&h)) {
                return Ok(());
            }
            return Err("host not in allowlist".into());
        }
        Ok(())
    }

    /// First decision for a connection known only by its destination IP, which is all
    /// msb hands the proxy (`CONNECT <ip>:<port>`). [`IpVerdict::NeedHost`] means the
    /// host name the client asks for (TLS SNI or HTTP Host) has to decide.
    pub fn by_ip(&self, addr: IpAddr) -> IpVerdict {
        let addr = unmap_ip(addr);
        if self.policy.egress == EgressMode::None {
            return IpVerdict::Deny("egress disabled".into());
        }
        for r in &self.deny {
            if r.matches_ip(addr) {
                return IpVerdict::Deny(format!("denied by rule: {}", r.raw()));
            }
        }
        let ip_allowed = self.allow.iter().any(|r| r.matches_ip(addr));
        match self.policy.egress {
            EgressMode::Allowlist if ip_allowed => IpVerdict::Allow,
            // Private and metadata addresses need an explicit IP/CIDR allow rule.
            _ if is_private_or_metadata_ip(addr) => {
                IpVerdict::Deny("private or metadata address blocked".into())
            }
            EgressMode::Allowlist => IpVerdict::NeedHost,
            _ if self.deny.iter().any(Rule::is_host) => IpVerdict::NeedHost,
            _ => IpVerdict::Allow,
        }
    }

    /// Decides a connection [`Matcher::by_ip`] left open, on the requested host name
    /// (`""` when none could be read). An allowlisted name must also resolve to the
    /// dialled IP, so a faked SNI/Host towards another address is refused: `Ok(true)`
    /// asks the caller to make that check.
    pub fn by_host(&self, host: &str) -> Result<bool, String> {
        let h = normalize_host(host);
        if self.policy.egress == EgressMode::None {
            return Err("egress disabled".into());
        }
        if h.is_empty() {
            return match self.policy.egress {
                EgressMode::Allowlist => {
                    Err("no host name (TLS SNI or HTTP Host) to match the allowlist".into())
                }
                _ => Ok(false),
            };
        }
        for r in &self.deny {
            if r.matches_host(&h) {
                return Err(format!("denied by rule: {}", r.raw()));
            }
        }
        if is_metadata_host(&h) {
            return Err("cloud metadata or local host blocked".into());
        }
        if self.policy.egress == EgressMode::Allowlist {
            if !self.allow.iter().any(|r| r.matches_host(&h)) {
                return Err("host not in allowlist".into());
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Evaluates a resolved IP address after DNS lookup (prevents DNS rebinding).
    pub fn evaluate_resolved_ip(&self, addr: IpAddr) -> Result<(), String> {
        let addr = unmap_ip(addr);
        if self.policy.egress == EgressMode::None {
            return Err("egress disabled".into());
        }
        for r in &self.deny {
            if r.matches_ip(addr) {
                return Err(format!("resolved ip denied by rule: {}", r.raw()));
            }
        }
        if is_private_or_metadata_ip(addr) {
            if self.policy.egress == EgressMode::Allowlist
                && self.allow.iter().any(|r| r.matches_ip(addr))
            {
                return Ok(());
            }
            return Err("resolved to private or metadata address".into());
        }
        Ok(())
    }
}

pub(crate) fn normalize_host(host: &str) -> String {
    host.trim()
        .to_ascii_lowercase()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string()
}

fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

fn cidr_contains(net: IpAddr, prefix_len: u8, addr: IpAddr) -> bool {
    match (net, addr) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix_len);
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix_len);
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

/// Returns `true` for loopback, RFC 1918, link-local, cloud metadata, CGNAT, ULA,
/// multicast, broadcast, and unspecified IP addresses.
pub fn is_private_or_metadata_ip(addr: IpAddr) -> bool {
    match unmap_ip(addr) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || a == 0 // 0.0.0.0/8
                || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64.0.0/10
                || (a == 198 && (18..=19).contains(&b)) // Benchmark 198.18.0.0/15
                || v4 == Ipv4Addr::new(169, 254, 169, 254)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || v6 == Ipv6Addr::from_str("fd00:ec2::254").unwrap()
        }
    }
}

/// Returns `true` for well-known cloud metadata or local hostnames.
pub fn is_metadata_host(host: &str) -> bool {
    let h = normalize_host(host);
    matches!(
        h.as_str(),
        "localhost" | "metadata" | "metadata.google.internal" | "metadata.goog" | "instance-data"
    ) || h.ends_with(".localhost")
        || h.ends_with(".internal.cloudapp.net")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_wildcards() {
        let p = NetworkPolicy::parse_spec(
            "allowlist:api.anthropic.com,*.pythonhosted.org",
            &["bad.pythonhosted.org".into()],
        )
        .unwrap();
        let m = Matcher::compile(&p).unwrap();

        assert!(m.evaluate_host("api.anthropic.com").is_ok());
        assert!(m.evaluate_host("API.ANTHROPIC.COM.").is_ok());
        assert!(m.evaluate_host("files.pythonhosted.org").is_ok());
        assert!(m.evaluate_host("pythonhosted.org").is_ok());
        assert!(m.evaluate_host("bad.pythonhosted.org").is_err());
        assert!(m.evaluate_host("evil.com").is_err());
        assert!(m.evaluate_host("1.1.1.1").is_err());
        assert!(m.evaluate_host("169.254.169.254").is_err());
        assert!(m.evaluate_host("metadata.google.internal").is_err());
    }

    #[test]
    fn public_blocks_private_and_dns_rebinding() {
        let m = Matcher::compile(&NetworkPolicy {
            egress: EgressMode::Public,
            allow: vec![],
            deny: vec!["evil.example.com".into()],
        })
        .unwrap();

        assert!(m.evaluate_host("example.com").is_ok());
        assert!(m.evaluate_host("evil.example.com").is_err());
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00:ec2::254",
            "localhost",
            "metadata.google.internal",
        ] {
            assert!(
                m.evaluate_host(blocked).is_err(),
                "expected {blocked} to be blocked"
            );
        }
        assert!(m
            .evaluate_resolved_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
            .is_err());
        assert!(m
            .evaluate_resolved_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
            .is_ok());
    }
}
