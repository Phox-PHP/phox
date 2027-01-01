//! The network, as the box sees it. This replaces the parts of wasmtime-wasi's sockets that
//! have to know what was granted: looking up names, and what goes through a connection.
//! TLS happens on the way, so that phox can read what it encrypts.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use rustls::ClientConnection;
use wasmtime::component::{HasData, Resource};
use wasmtime::{Result, format_err};
use wasmtime_wasi::p2::bindings::sockets::ip_name_lookup::{self, HostResolveAddressStream, ResolveAddressStream};
use wasmtime_wasi::p2::bindings::sockets::network::{
    self, ErrorCode, IpAddress, IpAddressFamily, IpSocketAddress, Network,
};
use wasmtime_wasi::p2::bindings::sockets::tcp::{self, HostTcpSocket, ShutdownType, TcpSocket};
use wasmtime_wasi::p2::pipe::{ClosedInputStream, ClosedOutputStream};
use wasmtime_wasi::p2::{
    DynInputStream, DynOutputStream, DynPollable, InputStream, OutputStream, Pollable, SocketError, SocketResult,
    StreamError, StreamResult,
};
use wasmtime_wasi::sockets::WasiSocketsCtxView;

use crate::http::Filter;
use crate::policy::{Access, Granted, NetPolicy, Scheme, normalize};
use crate::tls::Clients;
use crate::tls::api::{self, Address, Failure, Options, Problem, Session};

/// What one instance has going on.
#[derive(Default)]
pub struct Activity {
    /// Names that are being looked up, by the number of their resource.
    lookups: HashMap<u32, Vec<Granted>>,
    /// The box keeps them alive. Once it lets go, the connection is closed.
    links: Vec<Weak<Mutex<Link>>>,
}

pub struct Net<'a> {
    pub sockets: WasiSocketsCtxView<'a>,
    pub policy: &'a Arc<NetPolicy>,
    pub clients: &'a Clients,
    pub activity: &'a mut Activity,
}

pub struct HasNet;
impl HasData for HasNet {
    type Data<'a> = Net<'a>;
}

impl ip_name_lookup::Host for Net<'_> {
    fn resolve_addresses(
        &mut self,
        network: Resource<Network>,
        name: String,
    ) -> Result<Resource<ResolveAddressStream>, SocketError> {
        let granted = self.policy.permitted(self.policy.granted(&name));
        // Literal addresses need no lookup, and connect() checks them anyway.
        if granted.is_empty() && name.parse::<IpAddr>().is_err() {
            return Err(ErrorCode::AccessDenied.into());
        }
        let stream = ip_name_lookup::Host::resolve_addresses(&mut self.sockets, network, name)?;
        self.activity.lookups.insert(stream.rep(), granted);
        Ok(stream)
    }
}

impl HostResolveAddressStream for Net<'_> {
    fn resolve_next_address(
        &mut self,
        stream: Resource<ResolveAddressStream>,
    ) -> Result<Option<IpAddress>, SocketError> {
        let rep = stream.rep();
        let next = HostResolveAddressStream::resolve_next_address(&mut self.sockets, stream)?;
        if let (Some(ip), Some(granted)) = (&next, self.activity.lookups.get(&rep)) {
            let ip = match *ip {
                IpAddress::Ipv4((a, b, c, d)) => IpAddr::from([a, b, c, d]),
                IpAddress::Ipv6((a, b, c, d, e, f, g, h)) => IpAddr::from([a, b, c, d, e, f, g, h]),
            };
            self.policy.learn(ip.to_canonical(), granted);
        }
        Ok(next)
    }

    fn subscribe(&mut self, stream: Resource<ResolveAddressStream>) -> Result<Resource<DynPollable>> {
        HostResolveAddressStream::subscribe(&mut self.sockets, stream)
    }

    async fn drop(&mut self, stream: Resource<ResolveAddressStream>) -> Result<()> {
        self.activity.lookups.remove(&stream.rep());
        HostResolveAddressStream::drop(&mut self.sockets, stream).await
    }
}

impl network::Host for Net<'_> {
    fn convert_error_code(&mut self, error: SocketError) -> Result<ErrorCode> {
        network::Host::convert_error_code(&mut self.sockets, error)
    }
    fn network_error_code(&mut self, error: Resource<wasmtime::Error>) -> Result<Option<ErrorCode>> {
        network::Host::network_error_code(&mut self.sockets, error)
    }
}

impl network::HostNetwork for Net<'_> {
    fn drop(&mut self, network: Resource<Network>) -> Result<()> {
        network::HostNetwork::drop(&mut self.sockets, network)
    }
}

/// Sockets do what they always do.
macro_rules! forward {
    ($(fn $name:ident($($arg:ident: $type:ty),*) -> $result:ty;)*) => {
        $(fn $name(&mut self, this: Resource<TcpSocket> $(, $arg: $type)*) -> $result {
            HostTcpSocket::$name(&mut self.sockets, this $(, $arg)*)
        })*
    };
}

impl tcp::Host for Net<'_> {}

impl HostTcpSocket for Net<'_> {
    /// Except that what goes through a new connection is up to its `Link`.
    fn finish_connect(
        &mut self,
        this: Resource<TcpSocket>,
    ) -> SocketResult<(Resource<DynInputStream>, Resource<DynOutputStream>)> {
        let socket = || Resource::new_borrow(this.rep());
        let (input, output) = HostTcpSocket::finish_connect(&mut self.sockets, socket())?;
        let local = HostTcpSocket::local_address(&mut self.sockets, socket())?.into();
        let remote = HostTcpSocket::remote_address(&mut self.sockets, socket())?.into();
        let access = self.policy.access(remote).ok_or(ErrorCode::AccessDenied)?;

        let table = &mut *self.sockets.table;
        let link = Arc::new(Mutex::new(Link {
            ends: (local, remote),
            input: std::mem::replace(table.get_mut(&input)?, Box::new(ClosedInputStream)),
            output: std::mem::replace(table.get_mut(&output)?, Box::new(ClosedOutputStream)),
            queue: BytesMut::new(),
            access,
            filter: None,
            tls: None,
            refusal: None,
            policy: self.policy.clone(),
        }));
        *table.get_mut(&input)? = Box::new(Input(link.clone()));
        *table.get_mut(&output)? = Box::new(Output(link.clone()));
        self.activity.links.retain(|l| l.strong_count() > 0);
        self.activity.links.push(Arc::downgrade(&link));
        Ok((input, output))
    }

    async fn start_bind(
        &mut self,
        this: Resource<TcpSocket>,
        network: Resource<Network>,
        address: IpSocketAddress,
    ) -> SocketResult<()> {
        HostTcpSocket::start_bind(&mut self.sockets, this, network, address).await
    }

    async fn start_listen(&mut self, this: Resource<TcpSocket>) -> SocketResult<()> {
        HostTcpSocket::start_listen(&mut self.sockets, this).await
    }

    forward! {
        fn finish_bind() -> SocketResult<()>;
        fn start_connect(network: Resource<Network>, address: IpSocketAddress) -> SocketResult<()>;
        fn finish_listen() -> SocketResult<()>;
        fn accept() -> SocketResult<(Resource<TcpSocket>, Resource<DynInputStream>, Resource<DynOutputStream>)>;
        fn local_address() -> SocketResult<IpSocketAddress>;
        fn remote_address() -> SocketResult<IpSocketAddress>;
        fn is_listening() -> Result<bool>;
        fn address_family() -> Result<IpAddressFamily>;
        fn set_listen_backlog_size(value: u64) -> SocketResult<()>;
        fn keep_alive_enabled() -> SocketResult<bool>;
        fn set_keep_alive_enabled(value: bool) -> SocketResult<()>;
        fn keep_alive_idle_time() -> SocketResult<u64>;
        fn set_keep_alive_idle_time(value: u64) -> SocketResult<()>;
        fn keep_alive_interval() -> SocketResult<u64>;
        fn set_keep_alive_interval(value: u64) -> SocketResult<()>;
        fn keep_alive_count() -> SocketResult<u32>;
        fn set_keep_alive_count(value: u32) -> SocketResult<()>;
        fn hop_limit() -> SocketResult<u8>;
        fn set_hop_limit(value: u8) -> SocketResult<()>;
        fn receive_buffer_size() -> SocketResult<u64>;
        fn set_receive_buffer_size(value: u64) -> SocketResult<()>;
        fn send_buffer_size() -> SocketResult<u64>;
        fn set_send_buffer_size(value: u64) -> SocketResult<()>;
        fn subscribe() -> Result<Resource<DynPollable>>;
        fn shutdown(how: ShutdownType) -> SocketResult<()>;
        fn drop() -> Result<()>;
    }
}

impl Net<'_> {
    fn link(&self, c: &api::Connection) -> Option<Arc<Mutex<Link>>> {
        let ends = (socket_addr(&c.local)?, socket_addr(&c.remote)?);
        self.activity.links.iter().filter_map(Weak::upgrade).find(|l| l.lock().unwrap().ends == ends)
    }
}

fn socket_addr(a: &Address) -> Option<SocketAddr> {
    let ip = match a.ip.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(&a.ip[..]).unwrap()),
        16 => IpAddr::from(<[u8; 16]>::try_from(&a.ip[..]).unwrap()),
        _ => return None,
    };
    Some(SocketAddr::new(ip, a.port))
}

/// php/curl/tls.wit
impl api::Host for Net<'_> {
    fn start(&mut self, c: api::Connection, options: Options) -> Result<(), Failure> {
        let other = |message: String| Failure { problem: Problem::Other, message };
        let link = self.link(&c).ok_or_else(|| other("this connection is closed".into()))?;
        let mut link = link.lock().unwrap();
        let name = normalize(&String::from_utf8_lossy(&options.name));
        if link.tls.is_some() || link.filter.is_some() {
            return Err(other("this connection is in use already".into()));
        }
        if let Access::Sites(sites) = &mut link.access {
            sites.retain(|s| s.scheme == Scheme::Https && s.host == name);
            if sites.is_empty() {
                return Err(other(format!("PHP is not allowed to reach https://{name} at this address")));
            }
            if options.alpn.iter().any(|p| !matches!(&p[..], b"http/1.1" | b"http/1.0")) {
                return Err(other("phox can only read HTTP/1.1, and what was granted here are requests".into()));
            }
        }
        link.tls = Some(Tls {
            conn: self.clients.connect(&name, &options)?,
            received: Bytes::new(),
            told: false,
            error: None,
            checked: options.check_certificate && options.check_name,
            name,
        });
        link.pump();
        Ok(())
    }

    fn finish(&mut self, c: api::Connection) -> Result<Option<Session>, Failure> {
        let closed = || Failure { problem: Problem::Other, message: "this connection is closed".into() };
        let link = self.link(&c).ok_or_else(closed)?;
        let mut link = link.lock().unwrap();
        link.pump();
        let tls = link.tls.as_mut().ok_or_else(closed)?;
        match &tls.error {
            Some(Trouble::Tls(e)) => return Err(self.clients.explain(e, &tls.name, tls.checked)),
            Some(Trouble::Closed) => {
                let message = format!("{} closed the connection while TLS was starting", tls.name);
                return Err(Failure { problem: Problem::Other, message });
            }
            None => {}
        }
        if tls.conn.is_handshaking() {
            return Ok(None);
        }
        tls.told = true;
        let name = |s: Option<&'static str>| s.unwrap_or_default().replace("TLS13_", "TLS_");
        Ok(Some(Session {
            version: name(tls.conn.protocol_version().and_then(|v| v.as_str())).replace('_', "."),
            cipher: name(tls.conn.negotiated_cipher_suite().and_then(|s| s.suite().as_str())),
            group: name(tls.conn.negotiated_key_exchange_group().and_then(|g| g.name().as_str())),
            alpn: tls.conn.alpn_protocol().map(<[u8]>::to_vec),
        }))
    }

    fn certificates(&mut self, c: api::Connection) -> Vec<Vec<u8>> {
        let Some(link) = self.link(&c) else { return vec![] };
        let link = link.lock().unwrap();
        let certs = link.tls.as_ref().and_then(|t| t.conn.peer_certificates());
        certs.unwrap_or_default().iter().map(|c| c.to_vec()).collect()
    }

    fn refusal(&mut self, c: api::Connection) -> Option<String> {
        self.link(&c)?.lock().unwrap().refusal.clone()
    }

    fn close(&mut self, c: api::Connection) {
        if let Some(link) = self.link(&c) {
            let mut link = link.lock().unwrap();
            if let Some(tls) = &mut link.tls {
                tls.conn.send_close_notify();
                link.pump();
            }
        }
    }
}

/// A connection to the outside.
struct Link {
    ends: (SocketAddr, SocketAddr),
    /// The socket.
    input: DynInputStream,
    output: DynOutputStream,
    /// On its way to the socket, if not straight from the box.
    queue: BytesMut,
    access: Access,
    /// Reads the requests. Only there if that is what was granted, and something was sent.
    filter: Option<Filter>,
    tls: Option<Tls>,
    /// The box has sent what it must not. Nothing goes through any more.
    refusal: Option<String>,
    policy: Arc<NetPolicy>,
}

struct Tls {
    conn: ClientConnection,
    name: String,
    /// PHP wants the certificate to be good.
    checked: bool,
    /// From the socket, and not decrypted yet.
    received: Bytes,
    /// The box knows that the handshake is over.
    told: bool,
    error: Option<Trouble>,
}

enum Trouble {
    Tls(rustls::Error),
    Closed,
}

/// The most that the box can send, or phox reads, in one go.
const CHUNK: usize = 64 << 10;

fn denied() -> StreamError {
    StreamError::LastOperationFailed(ErrorCode::AccessDenied.into())
}

fn broken() -> StreamError {
    StreamError::LastOperationFailed(ErrorCode::ConnectionReset.into())
}

impl Tls {
    /// Is there anything that the box waits for? Data, the end, or an error.
    fn has_news(&mut self) -> bool {
        if self.error.is_some() {
            return true;
        }
        if !self.told {
            return !self.conn.is_handshaking();
        }
        !matches!(self.conn.reader().fill_buf(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }

    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        let mut reader = self.conn.reader();
        match reader.fill_buf() {
            Ok([]) => Err(StreamError::Closed),
            Ok(text) => {
                let text = Bytes::copy_from_slice(&text[..text.len().min(size)]);
                reader.consume(text.len());
                Ok(text)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && self.error.is_none() => Ok(Bytes::new()),
            // Cut off without a goodbye. Somebody in between may have done that.
            Err(_) => Err(broken()),
        }
    }
}

impl Link {
    /// Move what can be moved without waiting. Only for TLS.
    fn pump(&mut self) {
        let Some(tls) = &mut self.tls else { return };
        loop {
            while tls.conn.wants_write() {
                let _ = tls.conn.write_tls(&mut Queue(&mut self.queue)); // cannot fail
            }
            // An error shows when the box writes, or when there is nothing to read.
            let _ = send(&mut self.queue, &mut self.output);
            if tls.error.is_some() || !tls.conn.wants_read() {
                return;
            }
            if tls.received.is_empty() {
                match self.input.read(CHUNK) {
                    Ok(bytes) if bytes.is_empty() => return,
                    Ok(bytes) => tls.received = bytes,
                    Err(_) if tls.conn.is_handshaking() => {
                        tls.error = Some(Trouble::Closed);
                        return;
                    }
                    // Nothing to read means the end.
                    Err(StreamError::Closed) if tls.conn.read_tls(&mut io::empty()).is_ok() => return,
                    Err(_) => {
                        tls.error = Some(Trouble::Closed);
                        return;
                    }
                }
            }
            let result = tls.conn.read_tls(&mut (&mut tls.received).reader());
            let result = result.map_err(|e| rustls::Error::General(e.to_string()));
            if let Err(e) = result.and_then(|_| tls.conn.process_new_packets()) {
                tls.error = Some(Trouble::Tls(e));
                // Once more, as rustls has something to say to the server about it.
            }
        }
    }

    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.refusal.is_some() {
            return Err(StreamError::Closed);
        }
        self.pump();
        match &mut self.tls {
            Some(tls) => tls.read(size),
            None => self.input.read(size),
        }
    }

    fn poll_readable(&mut self, cx: &mut Context) -> Poll<()> {
        if self.refusal.is_some() {
            return Poll::Ready(());
        }
        loop {
            self.pump();
            let Some(tls) = &mut self.tls else { return self.input.ready().as_mut().poll(cx) };
            if tls.has_news() {
                return Poll::Ready(());
            }
            let input = self.input.ready().as_mut().poll(cx);
            if input.is_pending() && (self.queue.is_empty() || self.output.ready().as_mut().poll(cx).is_pending()) {
                return Poll::Pending;
            }
        }
    }

    fn poll_writable(&mut self, cx: &mut Context) -> Poll<()> {
        loop {
            self.pump();
            if self.refusal.is_some() || send(&mut self.queue, &mut self.output).is_err() {
                return Poll::Ready(()); // to hear what is wrong
            }
            if self.output.ready().as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            if self.queue.is_empty() {
                return Poll::Ready(());
            }
        }
    }

    /// What the box sends goes straight to the socket.
    fn is_direct(&self) -> bool {
        self.tls.is_none() && self.access == Access::Anything
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        if self.refusal.is_some() {
            return Err(denied());
        }
        if self.is_direct() {
            return self.output.check_write();
        }
        self.pump();
        send(&mut self.queue, &mut self.output)?;
        if self.tls.as_ref().is_some_and(|t| t.error.is_some()) {
            return Err(broken());
        }
        if !self.queue.is_empty() {
            return Ok(0);
        }
        Ok(self.output.check_write()?.min(CHUNK))
    }

    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        if self.refusal.is_some() {
            return Err(denied());
        }
        if self.is_direct() {
            return self.output.write(bytes);
        }
        if bytes.len() > CHUNK {
            return Err(StreamError::Trap(format_err!("not allowed to write {} bytes", bytes.len())));
        }
        if self.tls.as_ref().is_some_and(|t| !t.told) {
            return Err(denied()); // it has not seen the certificate
        }
        let bytes = match self.check(&bytes) {
            Ok(None) => bytes,
            Ok(Some(bytes)) => bytes,
            Err(why) => {
                self.policy.log(&why);
                self.refusal = Some(why);
                return Err(denied());
            }
        };
        match &mut self.tls {
            Some(tls) => tls.conn.writer().write_all(&bytes).map_err(|_| broken())?,
            None => self.queue.extend_from_slice(&bytes),
        }
        self.pump();
        send(&mut self.queue, &mut self.output)
    }

    /// Returns what may be sent now, if that is not just what the box wants to send. The filter
    /// holds back a request until it has read all of its head.
    fn check(&mut self, bytes: &[u8]) -> Result<Option<Bytes>, String> {
        let Access::Sites(sites) = &self.access else { return Ok(None) };
        if self.filter.is_none() {
            let scheme = if self.tls.is_some() { Scheme::Https } else { Scheme::Http };
            let here: Vec<_> = sites.iter().filter(|s| s.scheme == scheme).cloned().collect();
            if here.is_empty() {
                return Err(format!("all that is allowed here is HTTPS with {}", sites[0].authority()));
            }
            self.filter = Some(Filter::new(here));
        }
        let filter = self.filter.as_mut().unwrap();
        let mut out = Vec::new();
        filter.push(bytes, &mut out, |request| self.policy.permits_request(request))?;
        Ok(Some(out.into()))
    }
}

/// As much of the queue as the socket takes now.
fn send(queue: &mut BytesMut, output: &mut DynOutputStream) -> StreamResult<()> {
    while !queue.is_empty() {
        let n = output.check_write()?.min(queue.len());
        if n == 0 {
            break;
        }
        output.write(queue.split_to(n).freeze())?;
    }
    Ok(())
}

struct Queue<'a>(&'a mut BytesMut);
impl Write for Queue<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The two ends of a link that the box holds.
struct Input(Arc<Mutex<Link>>);
struct Output(Arc<Mutex<Link>>);

#[async_trait::async_trait]
impl Pollable for Input {
    async fn ready(&mut self) {
        std::future::poll_fn(|cx| self.0.lock().unwrap().poll_readable(cx)).await
    }
}

impl InputStream for Input {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        self.0.lock().unwrap().read(size)
    }
}

#[async_trait::async_trait]
impl Pollable for Output {
    async fn ready(&mut self) {
        std::future::poll_fn(|cx| self.0.lock().unwrap().poll_writable(cx)).await
    }
}

impl OutputStream for Output {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        self.0.lock().unwrap().write(bytes)
    }
    fn flush(&mut self) -> StreamResult<()> {
        self.0.lock().unwrap().output.flush()
    }
    fn check_write(&mut self) -> StreamResult<usize> {
        self.0.lock().unwrap().check_write()
    }
}
