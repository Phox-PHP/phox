//! What PHP may touch. Nothing, unless it is granted here.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use clap::Args;
use wasmtime::component::{HasData, Resource};
use wasmtime::{Result, bail, error::Context};
use wasmtime_wasi::p2::bindings::sockets::ip_name_lookup::{
    Host, HostResolveAddressStream, ResolveAddressStream,
};
use wasmtime_wasi::p2::bindings::sockets::network::{self, ErrorCode, IpAddress, Network};
use wasmtime_wasi::p2::{DynPollable, SocketError};
use wasmtime_wasi::sockets::{SocketAddrUse, WasiSocketsCtxView};

#[derive(Args, Clone, Debug)]
pub struct Grants {
    /// Let PHP read this directory. Repeatable, or separated by commas.
    #[arg(long, value_name = "DIR", value_delimiter = ',')]
    pub allow_read: Vec<PathBuf>,

    /// Let PHP read and write this directory.
    #[arg(long, value_name = "DIR", value_delimiter = ',')]
    pub allow_write: Vec<PathBuf>,

    /// Give every request an empty /tmp of its own. Uploads need it.
    #[arg(long)]
    pub allow_tmp: bool,

    /// Let PHP connect to this host. Without a port, to every port.
    #[arg(long, value_name = "HOST[:PORT]", value_delimiter = ',')]
    pub allow_net: Vec<NetGrant>,

    /// Let PHP use a database, by this name instead of a host: `mysql:host=NAME`. The variable
    /// holds `mysql://user:password@host:port/database`, and PHP does not get to see that.
    #[arg(long, value_name = "NAME=VARIABLE", value_delimiter = ',')]
    pub allow_db: Vec<DbGrant>,

    /// Connections to keep to one database, for all requests together.
    #[arg(long, value_name = "N", default_value_t = 16, value_parser = clap::value_parser!(u32).range(1..=10_000))]
    pub db_connections: u32,

    /// Let PHP see this environment variable.
    #[arg(long, value_name = "NAME", value_delimiter = ',')]
    pub allow_env: Vec<String>,

    /// Memory for one instance, in MiB. PHP's own memory_limit is separate.
    #[arg(long, value_name = "MIB", default_value_t = 512)]
    pub memory: usize,

    /// Seconds one request may take, waiting included. set_time_limit() can only lower it.
    #[arg(long, value_name = "SECONDS", default_value_t = 30.0)]
    pub timeout: f64,

    /// An extra php.ini line, such as `precision=5`.
    #[arg(long, value_name = "KEY=VALUE")]
    pub ini: Vec<String>,
}

impl Grants {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs_f64(self.timeout)
    }

    /// The directories to open, as (path, writable). A path is the same inside and outside.
    /// Grants add up. Reading a directory does not take away from writing one around it.
    pub fn dirs(&self) -> Result<Vec<(PathBuf, bool)>> {
        let mut dirs: Vec<(PathBuf, bool)> = Vec::new();
        for (list, write) in [(&self.allow_read, false), (&self.allow_write, true)] {
            for dir in list {
                let dir = canonical_dir(dir)?;
                match dirs.iter_mut().find(|(d, _)| *d == dir) {
                    Some(known) => known.1 |= write,
                    None => dirs.push((dir, write)),
                }
            }
        }
        let writable: Vec<PathBuf> = dirs.iter().filter(|(_, write)| *write).map(|(d, _)| d.clone()).collect();
        dirs.retain(|(d, write)| *write || !writable.iter().any(|w| d.starts_with(w)));
        Ok(dirs)
    }
}

pub fn canonical_dir(dir: &Path) -> Result<PathBuf> {
    let real = dir.canonicalize().with_context(|| format!("cannot open {}", dir.display()))?;
    if !real.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    Ok(real)
}

#[derive(Clone, Debug, PartialEq)]
pub struct NetGrant {
    host: String,
    port: Option<u16>,
}

impl std::str::FromStr for NetGrant {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            let (ip, tail) = rest.split_once(']').ok_or("missing ]")?;
            (ip, tail.strip_prefix(':'))
        } else if s.matches(':').count() == 1 {
            let (host, port) = s.split_once(':').unwrap();
            (host, Some(port))
        } else {
            (s, None)
        };
        if host.is_empty() {
            return Err("the host is empty".into());
        }
        let port = port.map(|p| p.parse().map_err(|_| format!("bad port {p:?}"))).transpose()?;
        Ok(Self { host: normalize(host), port })
    }
}

#[derive(Clone, Debug)]
pub struct DbGrant {
    pub name: String,
    pub variable: String,
}

impl std::str::FromStr for DbGrant {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.split_once('=') {
            Some((name, variable)) if !name.is_empty() && !variable.is_empty() => {
                Ok(Self { name: normalize(name), variable: variable.into() })
            }
            _ => Err("expected NAME=VARIABLE, where the environment variable holds the address".into()),
        }
    }
}

pub fn normalize(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// The network rules of one instance.
///
/// PHP connects to addresses, but people grant names. So an address is only allowed if it
/// was granted literally, or if phox itself resolved a granted name to it. What a name means
/// is thus decided out here, and a name nobody granted is never even sent to a DNS server.
#[derive(Default)]
pub struct NetPolicy {
    grants: Vec<NetGrant>,
    resolved: Mutex<Vec<(IpAddr, Option<u16>)>>,
}

impl NetPolicy {
    pub fn new(grants: &[NetGrant]) -> Self {
        let policy = Self { grants: grants.to_vec(), resolved: Mutex::default() };
        // This name has a fixed meaning (RFC 6761), and curl does not ask anyone for it.
        let ports = policy.ports_of("localhost");
        policy.learn(Ipv4Addr::LOCALHOST.into(), &ports);
        policy.learn(Ipv6Addr::LOCALHOST.into(), &ports);
        policy
    }

    /// The ports granted for a name. Empty if the name is not granted.
    fn ports_of(&self, name: &str) -> Vec<Option<u16>> {
        let name = normalize(name);
        self.grants.iter().filter(|g| g.host == name).map(|g| g.port).collect()
    }

    fn learn(&self, ip: IpAddr, ports: &[Option<u16>]) {
        let mut resolved = self.resolved.lock().unwrap();
        for &port in ports {
            if !resolved.contains(&(ip, port)) {
                resolved.push((ip, port));
            }
        }
    }

    pub fn allows(&self, addr: SocketAddr, use_: SocketAddrUse) -> bool {
        match use_ {
            SocketAddrUse::TcpConnect => {}
            // The OS picks a local port for every outgoing connection, and that counts as
            // a bind. It is harmless alone: to listen takes a check of its own.
            SocketAddrUse::TcpBind => return addr.ip().is_unspecified() && addr.port() == 0,
            _ => return false, // no listening, no UDP
        }
        let ip = addr.ip().to_canonical();
        let port_ok = |port: Option<u16>| port.is_none_or(|p| p == addr.port());
        self.grants.iter().any(|g| g.host.parse() == Ok(ip) && port_ok(g.port))
            || self.resolved.lock().unwrap().iter().any(|&(i, p)| i == ip && port_ok(p))
    }
}

/// Replaces wasmtime-wasi's all-or-nothing DNS with one that asks the policy.
pub struct Dns<'a> {
    pub sockets: WasiSocketsCtxView<'a>,
    pub policy: &'a NetPolicy,
    pub pending: &'a mut HashMap<u32, Vec<Option<u16>>>,
}

pub struct HasDns;
impl HasData for HasDns {
    type Data<'a> = Dns<'a>;
}

impl Host for Dns<'_> {
    fn resolve_addresses(
        &mut self,
        network: Resource<Network>,
        name: String,
    ) -> Result<Resource<ResolveAddressStream>, SocketError> {
        let ports = self.policy.ports_of(&name);
        // Literal addresses need no lookup, and connect() checks them anyway.
        if ports.is_empty() && name.parse::<IpAddr>().is_err() {
            return Err(ErrorCode::AccessDenied.into());
        }
        let stream = Host::resolve_addresses(&mut self.sockets, network, name)?;
        self.pending.insert(stream.rep(), ports);
        Ok(stream)
    }
}

impl HostResolveAddressStream for Dns<'_> {
    fn resolve_next_address(
        &mut self,
        stream: Resource<ResolveAddressStream>,
    ) -> Result<Option<IpAddress>, SocketError> {
        let rep = stream.rep();
        let next = HostResolveAddressStream::resolve_next_address(&mut self.sockets, stream)?;
        if let (Some(ip), Some(ports)) = (&next, self.pending.get(&rep)) {
            let ip = match *ip {
                IpAddress::Ipv4((a, b, c, d)) => IpAddr::from([a, b, c, d]),
                IpAddress::Ipv6((a, b, c, d, e, f, g, h)) => IpAddr::from([a, b, c, d, e, f, g, h]),
            };
            self.policy.learn(ip.to_canonical(), ports);
        }
        Ok(next)
    }

    fn subscribe(&mut self, stream: Resource<ResolveAddressStream>) -> Result<Resource<DynPollable>> {
        HostResolveAddressStream::subscribe(&mut self.sockets, stream)
    }

    async fn drop(&mut self, stream: Resource<ResolveAddressStream>) -> Result<()> {
        self.pending.remove(&stream.rep());
        HostResolveAddressStream::drop(&mut self.sockets, stream).await
    }
}

impl network::Host for Dns<'_> {
    fn convert_error_code(&mut self, error: SocketError) -> Result<ErrorCode> {
        network::Host::convert_error_code(&mut self.sockets, error)
    }
    fn network_error_code(
        &mut self,
        error: Resource<wasmtime::Error>,
    ) -> Result<Option<ErrorCode>> {
        network::Host::network_error_code(&mut self.sockets, error)
    }
}

impl network::HostNetwork for Dns<'_> {
    fn drop(&mut self, network: Resource<Network>) -> Result<()> {
        network::HostNetwork::drop(&mut self.sockets, network)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(grants: &[&str]) -> NetPolicy {
        NetPolicy::new(&grants.iter().map(|g| g.parse().unwrap()).collect::<Vec<_>>())
    }
    fn connect(p: &NetPolicy, addr: &str) -> bool {
        p.allows(addr.parse().unwrap(), SocketAddrUse::TcpConnect)
    }

    #[test]
    fn nothing_is_allowed_by_default() {
        let p = policy(&[]);
        assert!(!connect(&p, "127.0.0.1:80"));
        assert!(p.ports_of("example.com").is_empty());
    }

    #[test]
    fn literal_addresses_match_with_their_port() {
        let p = policy(&["10.0.0.5:3306", "[::1]:80", "192.0.2.1"]);
        assert!(connect(&p, "10.0.0.5:3306"));
        assert!(!connect(&p, "10.0.0.5:22"));
        assert!(connect(&p, "[::1]:80"));
        assert!(connect(&p, "192.0.2.1:1234"));
        // An IPv4 address in IPv6 clothes is the same address.
        assert!(connect(&p, "[::ffff:10.0.0.5]:3306"));
        assert!(!connect(&p, "[::ffff:10.0.0.6]:3306"));
    }

    #[test]
    fn names_only_count_once_phox_resolved_them() {
        let p = policy(&["DB.internal:5432"]);
        assert!(!connect(&p, "10.1.1.1:5432"));
        p.learn("10.1.1.1".parse().unwrap(), &p.ports_of("db.internal."));
        assert!(connect(&p, "10.1.1.1:5432"));
        assert!(!connect(&p, "10.1.1.1:22"));
        assert!(p.ports_of("db.internal.evil.com").is_empty());
        assert!(!connect(&p, "127.0.0.1:5432"));
    }

    #[test]
    fn localhost_is_always_this_machine() {
        let p = policy(&["localhost:80"]);
        assert!(connect(&p, "127.0.0.1:80") && connect(&p, "[::1]:80"));
        assert!(!connect(&p, "127.0.0.1:81"));
    }

    #[test]
    fn only_outgoing_tcp() {
        let p = policy(&["127.0.0.1"]);
        let any = "0.0.0.0:0".parse().unwrap();
        assert!(p.allows(any, SocketAddrUse::TcpBind));
        assert!(!p.allows(any, SocketAddrUse::TcpListen));
        assert!(!p.allows("127.0.0.1:80".parse().unwrap(), SocketAddrUse::TcpBind));
        assert!(!p.allows("127.0.0.1:80".parse().unwrap(), SocketAddrUse::TcpListen));
        assert!(!p.allows("127.0.0.1:80".parse().unwrap(), SocketAddrUse::UdpSend));
    }
}
