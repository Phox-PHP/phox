//! FastCGI, so that web servers can use phox in the place of PHP-FPM.
//! https://fastcgi-archives.github.io/FastCGI_Specification.html
//!
//! The web server is trusted to say who the visitor is, as with PHP-FPM. It is not trusted to pick
//! just any file, or to change PHP's settings.

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use bytes::{Buf, Bytes, BytesMut};
use hyper::header::{CONTENT_LENGTH, HeaderValue};
use hyper::{Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::sandbox::Request;
use crate::web::{self, MAX_BODY, Reply, Site, field, plain};

const MAX_PARAMS: usize = 4 << 20;

// Kinds of records.
const BEGIN_REQUEST: u8 = 1;
const ABORT_REQUEST: u8 = 2;
const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const GET_VALUES: u8 = 9;
const GET_VALUES_RESULT: u8 = 10;
const UNKNOWN_TYPE: u8 = 11;

const RESPONDER: u16 = 1;
const KEEP_CONNECTION: u8 = 1;

// How a request ended.
const COMPLETE: u8 = 0;
const ONE_AT_A_TIME: u8 = 1;
const UNKNOWN_ROLE: u8 = 3;

struct Record {
    kind: u8,
    id: u16,
    content: Bytes,
}

/// Takes the first record out of `buffer`, if all of it is there.
fn take_record(buffer: &mut BytesMut) -> io::Result<Option<Record>> {
    let Some(&[version, kind, id1, id0, length1, length0, padding, _]) = buffer.first_chunk() else {
        return Ok(None);
    };
    if version != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "this is not FastCGI"));
    }
    let length = u16::from_be_bytes([length1, length0]) as usize;
    let whole = 8 + length + padding as usize;
    if buffer.len() < whole {
        buffer.reserve(whole - buffer.len());
        return Ok(None);
    }
    let mut record = buffer.split_to(whole);
    record.advance(8);
    record.truncate(length);
    Ok(Some(Record { kind, id: u16::from_be_bytes([id1, id0]), content: record.freeze() }))
}

/// Names and values, each with its length in front. None if they are cut off.
fn pairs(mut bytes: &[u8]) -> Option<Params> {
    fn length(bytes: &mut &[u8]) -> Option<usize> {
        if bytes.first()? >> 7 == 0 {
            return Some(bytes.get_u8() as usize);
        }
        (bytes.len() >= 4).then(|| (bytes.get_u32() & 0x7fff_ffff) as usize)
    }
    let mut pairs = Vec::new();
    while !bytes.is_empty() {
        let (name, value) = (length(&mut bytes)?, length(&mut bytes)?);
        let (n, rest) = bytes.split_at_checked(name)?;
        let (v, rest) = rest.split_at_checked(value)?;
        bytes = rest;
        if let Ok(name) = std::str::from_utf8(n) {
            pairs.push((name.to_owned(), v.to_owned()));
        }
    }
    Some(pairs)
}

/// What the web server has sent of a request.
struct Incoming {
    id: u16,
    keep: bool,
    params: Vec<u8>,
    body: Vec<u8>,
    params_done: bool,
    body_done: bool,
    /// The answer, if this request is too large. The rest of it is still read, as a web server may only
    /// listen after it has sent everything.
    refused: Option<Reply>,
}

struct Connection {
    stream: TcpStream,
    read: BytesMut,
    /// Waits for `flush`.
    write: Vec<u8>,
}

impl Connection {
    /// The next record, or None if the web server has hung up. Dropping the future loses nothing.
    async fn record(&mut self) -> io::Result<Option<Record>> {
        loop {
            if let Some(record) = take_record(&mut self.read)? {
                return Ok(Some(record));
            }
            if self.stream.read_buf(&mut self.read).await? == 0 {
                return Ok(None);
            }
        }
    }

    fn push(&mut self, kind: u8, id: u16, content: &[u8]) {
        let ([id1, id0], [length1, length0]) = (id.to_be_bytes(), (content.len() as u16).to_be_bytes());
        self.write.extend([1, kind, id1, id0, length1, length0, 0, 0]);
        self.write.extend(content);
    }

    fn end(&mut self, id: u16, how: u8) {
        self.push(END_REQUEST, id, &[0, 0, 0, 0, how, 0, 0, 0]);
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.stream.write_all(&self.write).await?;
        self.write.clear();
        Ok(())
    }

    /// Answers records that are not about the request at hand.
    fn other(&mut self, record: &Record) {
        match record.kind {
            BEGIN_REQUEST => self.end(record.id, ONE_AT_A_TIME),
            GET_VALUES => {
                let asked = pairs(&record.content).unwrap_or_default();
                let known = asked.iter().any(|(name, _)| name == "FCGI_MPXS_CONNS");
                self.push(GET_VALUES_RESULT, 0, if known { b"\x0f\x01FCGI_MPXS_CONNS0" } else { b"" });
            }
            kind if record.id == 0 => self.push(UNKNOWN_TYPE, 0, &[kind, 0, 0, 0, 0, 0, 0, 0]),
            _ => {} // for a request that has ended
        }
    }

    /// The next request, or None if there are no more.
    async fn request(&mut self) -> io::Result<Option<Incoming>> {
        let mut request: Option<Incoming> = None;
        while let Some(record) = self.record().await? {
            match (&mut request, record.kind, &record.content[..]) {
                (None, BEGIN_REQUEST, &[role1, role0, flags, ..]) => {
                    if u16::from_be_bytes([role1, role0]) == RESPONDER {
                        request = Some(Incoming {
                            id: record.id,
                            keep: flags & KEEP_CONNECTION != 0,
                            params: vec![],
                            body: vec![],
                            params_done: false,
                            body_done: false,
                            refused: None,
                        });
                    } else {
                        self.end(record.id, UNKNOWN_ROLE);
                    }
                }
                (Some(r), ABORT_REQUEST, _) if r.id == record.id => {
                    self.end(record.id, COMPLETE);
                    request = None;
                }
                (Some(r), PARAMS, content) if r.id == record.id => {
                    r.params_done |= content.is_empty();
                    if r.params.len() + content.len() > MAX_PARAMS {
                        r.refused = Some(plain(431, "Request headers too large"));
                    } else {
                        r.params.extend(content);
                    }
                }
                (Some(r), STDIN, content) if r.id == record.id => {
                    r.body_done |= content.is_empty();
                    if r.body.len() + content.len() > MAX_BODY {
                        r.refused = Some(plain(413, "Request body too large"));
                    } else {
                        r.body.extend(content);
                    }
                }
                _ => self.other(&record),
            }
            self.flush().await?;
            if let Some(r) = request.take_if(|r| r.params_done && r.body_done) {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// Waits until nobody wants the answer to request `id` any more. Says if the connection is still there.
    async fn aborted(&mut self, id: u16) -> io::Result<bool> {
        while let Some(record) = self.record().await? {
            match record.kind {
                ABORT_REQUEST if record.id == id => return Ok(true),
                _ if record.id == id => {}
                _ => self.other(&record),
            }
        }
        Ok(false)
    }

    async fn reply(&mut self, id: u16, method: &str, mut reply: Reply) -> io::Result<()> {
        // To PHP programs that know CGI, this header is the status.
        if let Some(status) = reply.headers_mut().remove("status")
            && let Some(status) = status.as_bytes().get(..3).and_then(|s| StatusCode::from_bytes(s).ok())
        {
            *reply.status_mut() = status;
        }
        let status = reply.status();
        if status.is_informational() || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
            reply.body_mut().clear();
        } else if method != Method::HEAD {
            let length = HeaderValue::from(reply.body().len());
            reply.headers_mut().insert(CONTENT_LENGTH, length);
        }

        let mut head = vec![];
        if status != StatusCode::OK {
            // Without one it is 200. Caddy would pass this line on to the visitor.
            head.extend(format!("Status: {} {}\r\n", status.as_str(), status.canonical_reason().unwrap_or("")).bytes());
        }
        for (name, value) in reply.headers() {
            for part in [name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"] {
                head.extend(part);
            }
        }
        head.extend(b"\r\n");
        const MOST: usize = 65528; // in one record, and a multiple of 8
        for content in head.chunks(MOST).chain(reply.body().chunks(MOST)) {
            self.push(STDOUT, id, content);
            if self.write.len() > MOST {
                self.flush().await?;
            }
        }
        self.push(STDOUT, id, b"");
        self.end(id, COMPLETE);
        self.flush().await
    }
}

/// Visible ASCII stays. PHP decodes the rest, where that matters.
fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| if b.is_ascii_graphic() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

type Params = Vec<(String, Vec<u8>)>;

/// If there are two, PHP takes the last one, too.
fn get<'a>(params: &'a Params, name: &str) -> &'a [u8] {
    params.iter().rfind(|(n, _)| n == name).map_or(b"", |(_, value)| value)
}

/// The request for PHP, or None if it is not for a PHP file in the document root.
fn request(docroot: &Path, params: &Params, body: Vec<u8>) -> Option<Request> {
    let get = |name| get(params, name);
    let path = |name| Path::new(OsStr::from_bytes(get(name)));

    // The web server may see the document root at another path, such as in a container.
    let script = [docroot, path("DOCUMENT_ROOT")]
        .iter()
        .filter(|root| root.is_absolute())
        .find_map(|root| path("SCRIPT_FILENAME").strip_prefix(root).ok())
        .and_then(|below| web::find(docroot, below))
        .filter(|file| web::is_php(file))?;

    let [method, uri, query] = ["REQUEST_METHOD", "REQUEST_URI", "QUERY_STRING"].map(|name| encode(get(name)));
    let mut r = web::request(&method, &uri, &query, &script, docroot);
    r.body = body;
    for (name, value) in params {
        match name.as_str() {
            // phox knows better where things are.
            "SCRIPT_FILENAME" | "DOCUMENT_ROOT" | "PATH_TRANSLATED" => {}
            // PHP-FPM takes settings from these. Here they come from the operator alone.
            "PHP_VALUE" | "PHP_ADMIN_VALUE" => {}
            "HTTP_PROXY" => {} // httpoxy
            _ => r.server.push(field(name, value)),
        }
        let header = if name == "CONTENT_TYPE" { Some(name.as_str()) } else { name.strip_prefix("HTTP_") };
        if let Some(header) = header.filter(|_| !value.is_empty()) {
            r.headers.push(field(&header.to_ascii_lowercase().replace('_', "-"), value));
        }
    }
    if !get("SCRIPT_NAME").is_empty() {
        r.server.push(field("PHP_SELF", [get("SCRIPT_NAME"), get("PATH_INFO")].concat()));
    }
    Some(r)
}

async fn respond(site: &Site, incoming: Incoming) -> (Reply, String) {
    if let Some(reply) = incoming.refused {
        return (reply, String::new());
    }
    let Some(params) = pairs(&incoming.params) else {
        return (plain(400, "Bad request"), String::new());
    };
    match request(&site.docroot, &params, incoming.body) {
        Some(request) => (web::run(site, &request).await, request.method),
        None => {
            let [file, root] = ["SCRIPT_FILENAME", "DOCUMENT_ROOT"].map(|n| String::from_utf8_lossy(get(&params, n)));
            eprintln!("phox: SCRIPT_FILENAME {file:?} in DOCUMENT_ROOT {root:?} is not a PHP file of this site");
            (plain(404, "Not found"), String::new())
        }
    }
}

/// Answers the requests on one connection, one after the other.
pub async fn serve(site: &Site, stream: TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut connection = Connection { stream, read: BytesMut::new(), write: vec![] };
    while let Some(incoming) = connection.request().await? {
        let (id, keep) = (incoming.id, incoming.keep);
        tokio::select! {
            (reply, method) = respond(site, incoming) => connection.reply(id, &method, reply).await?,
            connected = connection.aborted(id) => {
                if !connected? {
                    break;
                }
                connection.end(id, COMPLETE);
                connection.flush().await?;
            }
        }
        if !keep {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_arrive_in_pieces() {
        let bytes = b"\x01\x05\x01\x02\x00\x03\x02\x00abc__\x01\x04\x00\x01\x00\x00\x00\x00";
        let mut buffer = BytesMut::new();
        let mut records = vec![];
        for b in bytes {
            buffer.extend([*b]);
            records.extend(take_record(&mut buffer).unwrap().map(|r| (r.kind, r.id, r.content)));
        }
        assert_eq!(records, [(STDIN, 0x102, Bytes::from("abc")), (PARAMS, 1, Bytes::new())]);
        assert!(take_record(&mut BytesMut::from("GET / HTTP/1.1")).is_err());
    }

    #[test]
    fn pairs_may_be_long_but_not_cut_off() {
        let long = [&b"\x01\x80\x00\x01\x00A"[..], &[b'x'; 256], b"\x01\x00B"].concat();
        assert_eq!(pairs(&long).unwrap(), [("A".into(), vec![b'x'; 256]), ("B".into(), vec![])]);
        for end in 1..long.len() {
            assert_eq!(pairs(&long[..end]).is_some(), end == long.len() - 3, "{end}");
        }
        assert!(pairs(b"\xff\xff\xff\xff\xff\xff\xff\xff").is_none());
    }
}
