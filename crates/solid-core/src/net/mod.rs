pub mod http_adapter;

use async_trait::async_trait;
use bytes::Bytes;
use std::fmt;
use std::net::SocketAddr;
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

/// Allow-list rule for `NetPolicy::AllowList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRule {
    /// Hostname (exact or `*.example.com` wildcard) or IP literal.
    pub host: String,
    /// Optional port restriction (`None` allows any port).
    pub port: Option<u16>,
}

impl NetRule {
    pub fn new(host: impl Into<String>, port: Option<u16>) -> Self {
        Self {
            host: host.into().to_ascii_lowercase(),
            port,
        }
    }

    pub fn matches_host_port(&self, host: &str, port: u16) -> bool {
        if let Some(p) = self.port {
            if p != port {
                return false;
            }
        }
        let host = host.to_ascii_lowercase();
        if self.host == "*" {
            return true;
        }
        if let Some(suffix) = self.host.strip_prefix("*.") {
            return host == suffix || host.ends_with(&format!(".{suffix}"));
        }
        self.host == host
    }

    pub fn matches_socket_addr(&self, addr: &SocketAddr) -> bool {
        self.matches_host_port(&addr.ip().to_string(), addr.port())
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
