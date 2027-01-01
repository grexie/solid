pub mod http_adapter;
pub mod websocket;

use async_trait::async_trait;
use bytes::Bytes;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// Outbound HTTP request passed through a `NetworkTunnel`.
#[derive(Debug, Clone)]
pub struct TunnelHttpRequest {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

/// Outbound HTTP response returned by a `NetworkTunnel`.
#[derive(Debug, Clone)]
pub struct TunnelHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

/// Trait object for a tunneled bidirectional TCP stream.
pub trait TunnelStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> TunnelStream for T {}

/// Pluggable network egress tunnel abstraction.
///
/// Supervisors use this to route all child HTTP/TCP traffic through an external proxy
/// or tunnel endpoint, enforce domain/IP filtering, and meter egress bytes.
#[async_trait]
pub trait NetworkTunnel: Send + Sync + 'static {
    async fn send_http(&self, req: TunnelHttpRequest) -> anyhow::Result<TunnelHttpResponse>;

    async fn connect_tcp(&self, _host: &str, _port: u16) -> anyhow::Result<Box<dyn TunnelStream>> {
        anyhow::bail!("raw TCP tunneling not implemented for this tunnel")
    }
}

/// Normalizes a hostname or IP literal by stripping optional IPv6 brackets `[...]`,
/// removing trailing DNS root dots `.`, and converting ASCII letters to lowercase.
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

/// Canonicalizes an IP address, unwrapping IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`)
/// into their underlying IPv4 address.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Returns `true` if `ip` belongs to a private, loopback, link-local (IMDS), CGNAT,
/// unspecified, ULA, multicast, or IPv4-mapped-IPv6 internal range that must be blocked
/// by default for SSRF protection unless explicitly allow-listed by IP literal.
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    v4.is_unspecified()
        || a == 0 // 0.0.0.0/8 ("this network")
        || v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local() // 169.254.0.0/16 (cloud IMDS)
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 (CGNAT)
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || a >= 240 // 240.0.0.0/4 reserved
}

pub fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segs = v6.segments();
    // SIIT IPv4-translated prefix ::ffff:0:0/96 (RFC 2765 / RFC 6145)
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> check embedded IPv4
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }
    // RFC 8215 NAT64 local-use translation prefix 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 6to4 IPv4 tunneling prefix 2002::/16 (embeds arbitrary IPv4 in bits 16..48)
    if segs[0] == 0x2002 {
        return true;
    }
    // Teredo tunneling prefix 2001::/32 (can encapsulate internal IPv4 targets)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // Deprecated IPv4-compatible IPv6 ::a.b.c.d (first 96 bits zero)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local Address (ULA)
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 Site-Local (deprecated)
}

/// Allow-list rule for `NetPolicy::AllowList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRule {
    /// Hostname (exact or `*.example.com` subdomain wildcard) or IP literal.
    pub host: String,
    /// Optional port restriction (`None` allows any port).
    pub port: Option<u16>,
}

impl NetRule {
    pub fn new(host: impl Into<String>, port: Option<u16>) -> Self {
        Self {
            host: normalize_host(&host.into()),
            port,
        }
    }

    /// Returns `true` if this rule specifies an explicit IP literal (not a hostname or wildcard).
    pub fn is_explicit_ip(&self) -> bool {
        normalize_host(&self.host).parse::<IpAddr>().is_ok()
    }

    /// Matches a normalized hostname or IP literal against this rule's host pattern.
    ///
    /// Note: `*.example.com` matches subdomains (`api.example.com`, `a.b.example.com`)
    /// and does **NOT** match the bare apex `example.com`.
    pub fn matches_host(&self, host: &str) -> bool {
        let rule_host = normalize_host(&self.host);
        let norm_host = normalize_host(host);
        if norm_host.is_empty() || rule_host.is_empty() {
            return false;
        }
        if rule_host == "*" {
            return true;
        }
        if let Some(suffix) = rule_host.strip_prefix("*.") {
            if suffix.is_empty() {
                return false;
            }
            return norm_host.len() > suffix.len() + 1
                && norm_host.ends_with(&format!(".{suffix}"));
        }
        // Canonical IP equality if both parse as IP addresses (handles IPv6 forms & ::ffff:v4)
        if let (Ok(r_ip), Ok(h_ip)) = (rule_host.parse::<IpAddr>(), norm_host.parse::<IpAddr>()) {
            return canonicalize_ip(r_ip) == canonicalize_ip(h_ip);
        }
        rule_host == norm_host
    }

    pub fn matches_host_port(&self, host: &str, port: u16) -> bool {
        if let Some(p) = self.port {
            if p != port {
                return false;
            }
        }
        self.matches_host(host)
    }

    pub fn matches_ip_port(&self, ip: IpAddr, port: u16) -> bool {
        if let Some(p) = self.port {
            if p != port {
                return false;
            }
        }
        if let Ok(r_ip) = normalize_host(&self.host).parse::<IpAddr>() {
            canonicalize_ip(r_ip) == canonicalize_ip(ip)
        } else {
            false
        }
    }

    pub fn matches_socket_addr(&self, addr: &SocketAddr) -> bool {
        self.matches_host_port(&addr.ip().to_string(), addr.port())
    }

    /// Returns `true` if `self` (a parent ceiling rule) strictly encompasses `child`.
    ///
    /// Enforces both host and port attenuation: if `child.port` is `None` (all ports),
    /// `self.port` MUST also be `None`.
    pub fn permits_rule(&self, child: &NetRule) -> bool {
        match (self.port, child.port) {
            (Some(_), None) => return false,
            (Some(pp), Some(cp)) if pp != cp => return false,
            _ => {}
        }
        let ph = normalize_host(&self.host);
        let ch = normalize_host(&child.host);
        if ph.is_empty() || ch.is_empty() {
            return false;
        }
        if ph == "*" {
            return true;
        }
        if ch == "*" {
            return false;
        }
        if let Some(csuf) = ch.strip_prefix("*.") {
            if csuf.is_empty() {
                return false;
            }
            if let Some(psuf) = ph.strip_prefix("*.") {
                return !psuf.is_empty()
                    && (csuf == psuf || csuf.ends_with(&format!(".{psuf}")));
            }
            return false;
        }
        self.matches_host(&ch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_only_matches_subdomains_and_normalizes_dots_and_ipv6() {
        let rule = NetRule::new("*.example.com.", Some(443));
        assert!(rule.matches_host_port("api.example.com", 443));
        assert!(rule.matches_host_port("API.EXAMPLE.COM.", 443));
        assert!(rule.matches_host_port("a.b.example.com", 443));
        assert!(!rule.matches_host_port("example.com", 443));
        assert!(!rule.matches_host_port("badexample.com", 443));

        let v6_rule = NetRule::new("[::1]", Some(8080));
        assert!(v6_rule.matches_host_port("::1", 8080));
        assert!(v6_rule.matches_host_port("[::1]", 8080));
        assert!(v6_rule.is_explicit_ip());
    }

    #[test]
    fn permits_rule_enforces_port_and_host_attenuation() {
        let parent_443 = NetRule::new("*.example.com", Some(443));
        // Child cannot omit port (wildcard all ports) when parent pins port 443
        assert!(!parent_443.permits_rule(&NetRule::new("api.example.com", None)));
        assert!(parent_443.permits_rule(&NetRule::new("api.example.com", Some(443))));
        assert!(!parent_443.permits_rule(&NetRule::new("example.com", Some(443))));
        assert!(parent_443.permits_rule(&NetRule::new("*.sub.example.com", Some(443))));
        assert!(!parent_443.permits_rule(&NetRule::new("*", Some(443))));

        let parent_any = NetRule::new("api.example.com", None);
        assert!(parent_any.permits_rule(&NetRule::new("api.example.com", Some(443))));
        assert!(parent_any.permits_rule(&NetRule::new("api.example.com", None)));
    }

    #[test]
    fn ssrf_ip_blocklist_covers_private_loopback_imds_cgnat_ula_mapped() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "64:ff9b:1::127.0.0.1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_blocked_ssrf_ip(ip), "expected {blocked} to be blocked");
            if let IpAddr::V6(v6) = ip {
                assert!(is_blocked_ipv6(v6), "expected IPv6 {blocked} to be blocked");
            }
        }
        for public in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(!is_blocked_ssrf_ip(ip), "expected {public} to be allowed");
        }
    }
}

/// Per-worker network access policy.
#[derive(Clone)]
pub enum NetPolicy {
    /// Full TCP/UDP/DNS/HTTP access (root supervisor / trusted CLI only).
    InheritRaw,
    /// All network access disabled.
    Deny,
    /// Allow only destinations matching at least one `NetRule`.
    AllowList(Vec<NetRule>),
    /// Route outbound HTTP/TCP traffic through a custom `NetworkTunnel`.
    Tunnel(Arc<dyn NetworkTunnel>),
}

impl fmt::Debug for NetPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InheritRaw => write!(f, "NetPolicy::InheritRaw"),
            Self::Deny => write!(f, "NetPolicy::Deny"),
            Self::AllowList(rules) => f.debug_tuple("NetPolicy::AllowList").field(rules).finish(),
            Self::Tunnel(_) => write!(f, "NetPolicy::Tunnel(<dyn NetworkTunnel>)"),
        }
    }
}
