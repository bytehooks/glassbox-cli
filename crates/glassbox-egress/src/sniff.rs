//! Reads the host name a client asks for from the first bytes of a TCP stream:
//! the TLS ClientHello `server_name`, or the HTTP/1.x `Host` header.
//!
//! msb hands the egress proxy only `CONNECT <ip>:<port>`, so hostname rules are
//! matched on this name (and the name must resolve to the dialled IP).

/// Most bytes read before giving up on finding a name.
pub const SNIFF_MAX: usize = 16 * 1024;

/// Returns the requested host (lowercase, no port, no trailing dot) and whether
/// `buf` holds enough to know. `("", true)` means there is no name to be had.
pub fn sniff_host(buf: &[u8]) -> (String, bool) {
    if buf.is_empty() {
        return (String::new(), false);
    }
    if buf[0] == 0x16 {
        return tls_sni(buf);
    }
    let Some(end) = find(buf, b"\r\n\r\n") else {
        if buf.len() >= SNIFF_MAX {
            return (String::new(), true);
        }
        // Not HTTP at all once the first line is in and it is not a request line.
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            if find(&buf[..nl], b" HTTP/1.").is_none() {
                return (String::new(), true);
            }
        }
        return (String::new(), false);
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                return (norm_host(v), true);
            }
        }
    }
    (String::new(), true)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn norm_host(h: &str) -> String {
    let h = h.trim().to_ascii_lowercase();
    let h = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else if h.matches(':').count() == 1 {
        h.split(':').next().unwrap_or("").to_string()
    } else {
        h
    };
    h.trim_end_matches('.').to_string()
}

/// Parses the `server_name` extension of a TLS ClientHello.
fn tls_sni(b: &[u8]) -> (String, bool) {
    if b.len() < 5 {
        return (String::new(), false);
    }
    let rec_len = u16::from_be_bytes([b[3], b[4]]) as usize;
    if b.len() < 5 + rec_len {
        return (String::new(), b.len() >= SNIFF_MAX);
    }
    let mut p = &b[5..5 + rec_len];
    if p.len() < 4 || p[0] != 0x01 {
        return (String::new(), true);
    }
    p = &p[4..];

    fn skip(p: &mut &[u8], n: usize) -> bool {
        if p.len() < n {
            return false;
        }
        *p = &p[n..];
        true
    }
    fn vec(p: &mut &[u8], len_bytes: usize) -> bool {
        if p.len() < len_bytes {
            return false;
        }
        let n = p[..len_bytes]
            .iter()
            .fold(0usize, |acc, &x| (acc << 8) | x as usize);
        skip(p, len_bytes + n)
    }
    // version + random, session id, cipher suites, compression methods
    if !skip(&mut p, 2 + 32) || !vec(&mut p, 1) || !vec(&mut p, 2) || !vec(&mut p, 1) || p.len() < 2
    {
        return (String::new(), true);
    }
    let ext_len = u16::from_be_bytes([p[0], p[1]]) as usize;
    let mut ext = &p[2..];
    if ext_len < ext.len() {
        ext = &ext[..ext_len];
    }
    while ext.len() >= 4 {
        let typ = u16::from_be_bytes([ext[0], ext[1]]);
        let n = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        if ext.len() < 4 + n {
            break;
        }
        let data = &ext[4..4 + n];
        ext = &ext[4 + n..];
        if typ != 0 || data.len() < 5 {
            continue;
        }
        let mut list = &data[2..];
        while list.len() >= 3 {
            let name_type = list[0];
            let nl = u16::from_be_bytes([list[1], list[2]]) as usize;
            if list.len() < 3 + nl {
                break;
            }
            if name_type == 0 {
                return (norm_host(&String::from_utf8_lossy(&list[3..3 + nl])), true);
            }
            list = &list[3 + nl..];
        }
    }
    (String::new(), true)
}

#[cfg(test)]
pub(crate) fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);

    let mut exts = Vec::new();
    // An unrelated extension first (supported_versions), then server_name.
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session id
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_tls_sni() {
        let hello = client_hello("API.Anthropic.com.");
        assert_eq!(sniff_host(&hello), ("api.anthropic.com".into(), true));
        // A partial record is not enough yet.
        assert_eq!(sniff_host(&hello[..20]), (String::new(), false));
    }

    #[test]
    fn reads_http_host() {
        let req = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.com:8080\r\n\r\n";
        assert_eq!(sniff_host(req), ("example.com".into(), true));
        assert_eq!(sniff_host(b"GET / HTTP/1.1\r\nHo"), (String::new(), false));
        assert_eq!(sniff_host(b"SSH-2.0-OpenSSH\r\n"), (String::new(), true));
        let v6 = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n";
        assert_eq!(sniff_host(v6), ("2001:db8::1".into(), true));
    }
}
