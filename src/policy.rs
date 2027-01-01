//! What PHP may touch. Nothing, unless it is granted here.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Args;
use serde_json::{Map, Value, json};
use wasmtime::{Result, bail, error::Context};
use wasmtime_wasi::sockets::SocketAddrUse;

use crate::http::Request;
use crate::rules::Rules;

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

    /// Let PHP connect to a host, or only send HTTP requests to a site.
    ///
    /// `example.com:25` allows whatever PHP wants to say there. Without a port, it is for all
    /// ports. `https://example.com` allows HTTPS to that site alone: phox reads each request,
    /// so PHP cannot get at other sites on the same address. `https://*.example.com` and
    /// `https://*` are for many sites, but only those with a public address.
    #[arg(long, value_name = "HOST[:PORT]|URL", value_delimiter = ',')]
    pub allow_net: Vec<NetGrant>,

    /// Let PHP turn off the certificate check for this host. phox checks anyway for others.
    #[arg(long, value_name = "HOST", value_delimiter = ',')]
    pub allow_insecure_tls: Vec<HostPattern>,

    /// Ask the rules in this JavaScript file about each connection and each request to a site.
    /// They can only forbid what is granted. Without an answer from them, it is forbidden.
    #[arg(long, value_name = "FILE")]
    pub rules: Option<PathBuf>,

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

/// A host by name or address, `*.example.com` for all names below one, or `*` for all names.
#[derive(Clone, Debug, PartialEq)]
pub struct HostPattern(String);

impl HostPattern {
    /// `name` is as `normalize` returns it.
    pub fn matches(&self, name: &str) -> bool {
        match self.0.strip_prefix('*') {
            Some(end) => name.len() > end.len() && name.ends_with(end) && name.parse::<IpAddr>().is_err(),
            None => self.0 == name,
        }
    }

    fn is_wildcard(&self) -> bool {
        self.0.starts_with('*')
    }
}

impl std::str::FromStr for HostPattern {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let host = normalize(s);
        let fixed = match host.strip_prefix('*') {
            Some("") => return Ok(Self(host)),
            Some(end) => end.strip_prefix('.').ok_or("a * stands for whole parts of a name, as in *.example.com")?,
            None => &host,
        };
        let is_name = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
        if fixed.is_empty() || !is_name(fixed) && fixed.parse::<IpAddr>().is_err() {
            return Err(format!("{s:?} is not a host"));
        }
        Ok(Self(host))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// One site: what comes before the path in a URL.
#[derive(Clone, Debug, PartialEq)]
pub struct Origin {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl Origin {
    /// As in a Host header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == self.scheme.port() { host } else { format!("{host}:{}", self.port) }
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme.name(), self.authority())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NetGrant {
    /// Only HTTP requests, and of this kind.
    scheme: Option<Scheme>,
    host: HostPattern,
    /// Always there if there is a scheme.
    port: Option<u16>,
}

impl std::str::FromStr for NetGrant {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (scheme, rest) = match s.split_once("://") {
            Some(("http", rest)) => (Some(Scheme::Http), rest),
            Some(("https", rest)) => (Some(Scheme::Https), rest),
            Some((other, _)) => return Err(format!("phox does not know {other}://, use HOST:PORT")),
            None => (None, s),
        };
        let rest = if scheme.is_some() { rest.strip_suffix('/').unwrap_or(rest) } else { rest };
        if rest.contains('/') {
            return Err("a grant is for a whole site, so leave out the path".into());
        }
        let (host, port) = if let Some(rest) = rest.strip_prefix('[') {
            let (ip, tail) = rest.split_once(']').ok_or("missing ]")?;
            (ip, tail.strip_prefix(':'))
        } else if rest.matches(':').count() == 1 {
            let (host, port) = rest.split_once(':').unwrap();
            (host, Some(port))
        } else {
            (rest, None)
        };
        let port = port.map(|p| p.parse().map_err(|_| format!("bad port {p:?}"))).transpose()?;
        let host: HostPattern = host.parse()?;
        if host.is_wildcard() && scheme.is_none() {
            return Err("a * only works for sites, as in https://*.example.com".into());
        }
        Ok(Self { scheme, host, port: port.or(scheme.map(Scheme::port)) })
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

/// For text that came out of the box. It must not forge log lines or talk to the terminal.
pub fn printable(text: &str) -> String {
    let mut line = String::new();
    for c in text.chars() {
        if c.is_control() { line.extend(c.escape_default()) } else { line.push(c) }
    }
    line
}

/// One way to write each host, so that they can be compared.
pub fn normalize(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.parse::<IpAddr>().map_or(host, |ip| ip.to_canonical().to_string())
}

/// What may go through a connection.
#[derive(Clone, Debug, PartialEq)]
pub enum Access {
    Anything,
    /// HTTP requests to these sites.
    Sites(Vec<Origin>),
}

/// A grant, for one name that it covers.
#[derive(Clone, Debug, PartialEq)]
pub struct Granted {
    name: String,
    scheme: Option<Scheme>,
    port: Option<u16>,
    /// By a wildcard. The operator had the internet in mind, and not whatever a stranger's DNS
    /// server says, such as 127.0.0.1 or an address that only this machine can reach.
    public_only: bool,
}

/// What one instance may do on the network.
///
/// PHP connects to addresses, but people grant names. So an address is only allowed if it
/// was granted literally, or if phox itself resolved a granted name to it. What a name means
/// is thus decided out here, and a name nobody granted is never even sent to a DNS server.
#[derive(Default)]
pub struct NetPolicy {
    grants: Vec<NetGrant>,
    resolved: Mutex<Vec<(IpAddr, Granted)>>,
    rules: Option<Arc<Rules>>,
    /// The request that PHP works on, and what the rules said about connections it wanted.
    subject: Mutex<Value>,
    answers: Mutex<HashMap<(String, u16), bool>>,
}

impl NetPolicy {
    /// With a wildcard, a script can look up as many names as it likes.
    const MAX_NAMES: usize = 1000;

    pub fn new(grants: &[NetGrant], rules: Option<Arc<Rules>>) -> Self {
        let policy = Self { grants: grants.to_vec(), rules, ..Self::default() };
        // This name has a fixed meaning (RFC 6761), and curl does not ask anyone for it.
        let localhost = policy.granted("localhost");
        policy.learn(Ipv4Addr::LOCALHOST.into(), &localhost);
        policy.learn(Ipv6Addr::LOCALHOST.into(), &localhost);
        // An address needs no lookup at all.
        for grant in grants {
            if let Ok(ip) = grant.host.0.parse::<IpAddr>() {
                policy.learn(ip, &policy.granted(&grant.host.0));
            }
        }
        policy
    }

    /// On whose behalf PHP acts from now on.
    pub fn set_subject(&self, subject: Value) {
        *self.subject.lock().unwrap() = subject;
        self.answers.lock().unwrap().clear();
    }

    /// Empty if the name is not granted.
    pub fn granted(&self, name: &str) -> Vec<Granted> {
        let name = normalize(name);
        let grants = self.grants.iter().filter(|g| g.host.matches(&name));
        grants
            .map(|g| Granted { name: name.clone(), scheme: g.scheme, port: g.port, public_only: g.host.is_wildcard() })
            .collect()
    }

    /// What is left of these after asking the rules. Comes before the lookup, as even that
    /// tells someone something.
    pub fn permitted(&self, mut granted: Vec<Granted>) -> Vec<Granted> {
        // Without a port, this has to wait for the connection.
        granted.retain(|g| g.port.is_none_or(|port| self.permits_connection(&g.name, port)));
        granted
    }

    fn permits_connection(&self, host: &str, port: u16) -> bool {
        let Some(rules) = &self.rules else { return true };
        let key = (host.to_owned(), port);
        let mut answers = self.answers.lock().unwrap();
        if let Some(answer) = answers.get(&key) {
            return *answer;
        }
        if answers.len() >= Self::MAX_NAMES {
            return false;
        }
        let action = json!({ "id": "net.connect", "host": host, "port": port });
        let answer = rules.allow(&action, &self.subject.lock().unwrap());
        if let Err(why) = &answer {
            self.log(&format!("connection to {host}:{port}: {why}"));
        }
        answers.insert(key, answer.is_ok());
        answer.is_ok()
    }

    /// Whether the rules agree to a request that fits the grants.
    pub fn permits_request(&self, r: &Request) -> Result<(), String> {
        let Some(rules) = &self.rules else { return Ok(()) };
        let (path, query) = r.target.split_at(r.target.iter().position(|b| *b == b'?').unwrap_or(r.target.len()));
        let (path, query) = (encoded(path), encoded(query.strip_prefix(b"?").unwrap_or_default()));
        let url = format!("{}{path}{}{query}", r.site, if query.is_empty() { "" } else { "?" });
        let why = |why: String| format!("{} {url}: {why}", r.method);
        // For the server, /public/../secret may be the same as /secret. A rule would not notice.
        if has_dots(&path) {
            return Err(why("the path has . or .. in it, or could have".into()));
        }
        let mut headers = Map::new();
        for (name, value) in &r.headers {
            let value = String::from_utf8_lossy(value);
            match headers.entry(name.to_ascii_lowercase()).or_insert_with(|| "".into()) {
                Value::String(all) if !all.is_empty() => *all += &format!(", {value}"),
                all => *all = value.into(),
            }
        }
        let action = json!({
            "id": "http.request", "method": r.method, "url": url, "scheme": r.site.scheme.name(),
            "host": r.site.host, "port": r.site.port, "path": path, "query": query, "headers": headers,
        });
        rules.allow(&action, &self.subject.lock().unwrap()).map_err(why)
    }

    /// Note that a name has this address. `granted` is what the functions above left of it.
    pub fn learn(&self, ip: IpAddr, granted: &[Granted]) {
        let mut resolved = self.resolved.lock().unwrap();
        for g in granted.iter().filter(|g| !g.public_only || is_public(ip)) {
            let new = (ip, g.clone());
            if resolved.len() < Self::MAX_NAMES && !resolved.contains(&new) {
                resolved.push(new);
            }
        }
    }

    /// What PHP may do at an address, if anything.
    pub fn access(&self, addr: SocketAddr) -> Option<Access> {
        let ip = addr.ip().to_canonical();
        let resolved = self.resolved.lock().unwrap();
        let mut sites = Vec::new();
        for (_, g) in resolved.iter().filter(|(i, g)| *i == ip && g.port.is_none_or(|p| p == addr.port())) {
            if !self.permits_connection(&g.name, addr.port()) {
                continue;
            }
            match g.scheme {
                Some(scheme) => sites.push(Origin { scheme, host: g.name.clone(), port: addr.port() }),
                None => return Some(Access::Anything),
            }
        }
        (!sites.is_empty()).then_some(Access::Sites(sites))
    }

    /// Tell the operator what was refused. The app may not show it to anyone.
    pub fn log(&self, why: &str) {
        eprintln!("phox: refused: {}", printable(why));
    }

    pub fn allows(&self, addr: SocketAddr, use_: SocketAddrUse) -> bool {
        match use_ {
            SocketAddrUse::TcpConnect => self.access(addr).is_some(),
            // The OS picks a local port for every outgoing connection, and that counts as
            // a bind. It is harmless alone: to listen takes a check of its own.
            SocketAddrUse::TcpBind => addr.ip().is_unspecified() && addr.port() == 0,
            _ => false, // no listening, no UDP
        }
    }
}

/// As it would be in a URL: everything but ASCII is in the form of %C3.
fn encoded(target: &[u8]) -> String {
    target.iter().map(|b| if b.is_ascii() { char::from(*b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Could a part of the path mean "here" or "up", for any kind of server? They disagree about
/// backslashes, about what comes after a semicolon, and about when to decode.
fn has_dots(path: &str) -> bool {
    let mut path = path.to_owned();
    // Decoding until nothing changes could take a script's path hours.
    for _ in 0..4 {
        if path.split(['/', '\\']).any(|part| matches!(part.split(';').next(), Some("." | ".."))) {
            return true;
        }
        let decoded = crate::web::percent_decode(&path);
        if decoded == path {
            return false;
        }
        path = decoded;
    }
    true
}

/// An address that anyone on the internet could connect to as well.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0 // this network
                || a == 100 && b & 0xc0 == 64 // the provider's
                || a == 192 && b == 0 && c == 0 // protocols
                || a == 198 && b & 0xfe == 18 // benchmarks
                || a >= 224 // multicast and reserved
                || ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_documentation())
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let v4 = |high: u16, low: u16| is_public(IpAddr::V4(((high as u32) << 16 | low as u32).into()));
            match s {
                [0x64, 0xff9b, 0, 0, 0, 0, high, low] => v4(high, low), // NAT64
                [0x2002, high, low, ..] => v4(high, low),               // 6to4
                [0x2001, b, ..] => b >= 0x200 && b != 0xdb8,            // protocols, documentation
                [0x3fff, b, ..] => b >= 0x1000,                         // documentation
                _ => s[0] & 0xe000 == 0x2000,                           // all that was given out so far
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(grants: &[&str]) -> NetPolicy {
        NetPolicy::new(&grants.iter().map(|g| g.parse().unwrap()).collect::<Vec<_>>(), None)
    }
    fn connect(p: &NetPolicy, addr: &str) -> bool {
        p.allows(addr.parse().unwrap(), SocketAddrUse::TcpConnect)
    }

    #[test]
    fn nothing_is_allowed_by_default() {
        let p = policy(&[]);
        assert!(!connect(&p, "127.0.0.1:80"));
        assert!(p.granted("example.com").is_empty());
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
        p.learn("10.1.1.1".parse().unwrap(), &p.granted("db.internal."));
        assert!(connect(&p, "10.1.1.1:5432"));
        assert!(!connect(&p, "10.1.1.1:22"));
        assert!(p.granted("db.internal.evil.com").is_empty());
        assert!(!connect(&p, "127.0.0.1:5432"));
    }

    #[test]
    fn a_site_is_all_that_its_address_is_good_for() {
        let p = policy(&["https://a.example", "http://b.example:8080/", "https://[2001:DB8:0::1]"]);
        let ip = "192.0.2.1".parse().unwrap();
        p.learn(ip, &p.granted("A.example"));
        p.learn(ip, &p.granted("b.example"));
        let sites = |addr: &str| match p.access(addr.parse().unwrap()) {
            Some(Access::Sites(sites)) => sites.iter().map(Origin::to_string).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(sites("192.0.2.1:443"), ["https://a.example"]);
        assert_eq!(sites("192.0.2.1:8080"), ["http://b.example:8080"]);
        assert_eq!(sites("[2001:db8::1]:443"), ["https://[2001:db8::1]"]);
        assert!(!connect(&p, "192.0.2.1:80"));
    }

    #[test]
    fn grants_that_make_no_sense_are_refused() {
        for bad in ["", ":80", "https://", "https://a/b", "https://a/b/", "ftp://a", "a/b", "*", "*.a:80", "https://*a", "a b", "https://u@a", "a:x", "https://a:0x50"] {
            assert!(bad.parse::<NetGrant>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_wildcard_is_for_names_with_a_public_address() {
        let p = policy(&["https://*.example.com", "https://intra.example.com"]);
        assert!(p.granted("example.com").is_empty() && p.granted("evilexample.com").is_empty());
        let learned = |name: &str, ip: &str| {
            let before = p.resolved.lock().unwrap().len();
            p.learn(ip.parse().unwrap(), &p.granted(name));
            p.resolved.lock().unwrap().len() > before
        };
        for private in [
            "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
            "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1",
            "64:ff9b::7f00:1", "2002:7f00:1::", "2001::1",
        ] {
            assert!(!learned("a.example.com", private), "{private}");
        }
        for public in ["1.1.1.1", "172.32.0.1", "2606:4700:4700::1111", "2001:4860:4860::8888", "64:ff9b::101:101"] {
            assert!(learned("a.b.example.com", public), "{public}");
        }
        // Named in full, a private address is fine.
        assert!(learned("intra.example.com", "10.0.0.1"));
        // An address is not a name.
        assert!(policy(&["https://*"]).granted("1.1.1.1").is_empty());
    }

    #[test]
    fn paths_that_go_up_are_noticed() {
        for bad in ["/..", "/a/../b", "/a/./b", "/a/%2e%2E/b", "/a/%2e./b", "/a/..%2fb", "/a\\..\\b", "/a/..;x/b", "/%252e%252e/b", "/a/..%5cb", ".", "/%252525252525"] {
            assert!(has_dots(bad), "{bad}");
        }
        for good in ["/", "/a/...", "/.well-known/x", "/a..b", "/a;..", "/100%", "/a%2fb", "/%25", "/v1.2/"] {
            assert!(!has_dots(good), "{good}");
        }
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
