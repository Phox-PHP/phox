//! HTTP or FastCGI on the outside, PHP requests on the inside.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper_util::rt::TokioIo;
use tokio::sync::Mutex;
use wasmtime::{Result, bail, error::Context};

use crate::fastcgi;
use crate::sandbox::{Field, Instance, Mode, Request, Response, Sandbox, TimedOut};

pub const MAX_BODY: usize = 32 << 20;

pub struct Site {
    pub sandbox: Arc<Sandbox>,
    pub docroot: PathBuf,
    pub timeout: Duration,
    pub mode: Mode,
    pub shared: Mutex<Option<Instance>>,
}

impl Site {
    pub async fn respond(&self, request: &Request) -> Result<Response> {
        if self.mode != Mode::Reuse {
            return self.sandbox.instance().await?.handle(request, self.timeout).await;
        }
        let mut shared = self.shared.lock().await;
        // A trap leaves the instance unusable, so it only goes back after a success.
        let mut instance = match shared.take() {
            Some(i) => i,
            None => self.sandbox.instance().await?,
        };
        let response = instance.handle(request, self.timeout).await?;
        *shared = Some(instance);
        Ok(response)
    }
}

pub fn field(name: &str, value: impl AsRef<[u8]>) -> Field {
    Field { name: name.into(), value: value.as_ref().to_vec() }
}

pub fn request(method: &str, uri: &str, query: &str, script: &Path, docroot: &Path) -> Request {
    let script_name = format!("/{}", script.strip_prefix(docroot).unwrap_or(script).display());
    let filename = script.to_string_lossy();
    Request {
        method: method.into(),
        uri: uri.into(),
        query: query.into(),
        script: filename.to_string(),
        headers: vec![],
        server: vec![
            field("REQUEST_METHOD", method),
            field("REQUEST_URI", uri),
            field("QUERY_STRING", query),
            field("SCRIPT_FILENAME", filename.as_bytes()),
            field("SCRIPT_NAME", &script_name),
            field("PHP_SELF", &script_name),
            field("DOCUMENT_ROOT", docroot.to_string_lossy().as_bytes()),
            field("SERVER_PROTOCOL", "HTTP/1.1"),
            field("SERVER_SOFTWARE", "phox"),
            field("GATEWAY_INTERFACE", "CGI/1.1"),
        ],
        body: vec![],
    }
}

/// A GET request for a URL such as `/blog?page=2`.
pub fn get(docroot: &Path, url: &str) -> Result<Request> {
    let uri = url.parse::<hyper::Uri>().with_context(|| format!("bad URL {url:?}"))?;
    match route(docroot, uri.path()) {
        Route::Php(script) => {
            let mut r = request("GET", url, uri.query().unwrap_or(""), &script, docroot);
            r.server.push(field("HTTP_HOST", "localhost"));
            r.server.push(field("SERVER_NAME", "localhost"));
            r.server.push(field("SERVER_PORT", "80"));
            r.server.push(field("REMOTE_ADDR", "127.0.0.1"));
            r.headers.push(field("host", "localhost"));
            Ok(r)
        }
        _ => bail!("{url} does not lead to a PHP file"),
    }
}

enum Route {
    Php(PathBuf),
    File(PathBuf),
    NotFound,
}

/// A file that exists is served, a .php file is run, and the rest goes to index.php.
fn route(docroot: &Path, path: &str) -> Route {
    let decoded = percent_decode(path);
    if Path::new(&decoded).components().any(|part| part == Component::ParentDir) {
        return Route::NotFound;
    }
    match find(docroot, decoded.as_ref()) {
        Some(file) if is_php(&file) => Route::Php(file),
        Some(file) => Route::File(file),
        None => {
            let index = docroot.join("index.php");
            if index.is_file() { Route::Php(index) } else { Route::NotFound }
        }
    }
}

/// A file in the document root that anyone may ask for. Links are followed, but not out of it.
pub fn find(docroot: &Path, path: &Path) -> Option<PathBuf> {
    let mut file = docroot.to_owned();
    for part in path.components() {
        match part {
            Component::Normal(p) if p.as_encoded_bytes().starts_with(b".") && p != ".well-known" => return None,
            Component::Normal(p) => file.push(p),
            Component::RootDir | Component::CurDir => {}
            _ => return None,
        }
    }
    file.canonicalize().ok().filter(|real| real.is_file() && real.starts_with(docroot))
}

pub fn is_php(file: &Path) -> bool {
    file.extension().is_some_and(|e| e == "php")
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten().filter(|h| h.iter().all(u8::is_ascii_hexdigit));
        match hex.and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub type Reply = hyper::Response<Bytes>;

pub fn plain(status: u16, text: &str) -> Reply {
    hyper::Response::builder().status(status).body(Bytes::from(format!("{text}\n"))).unwrap()
}

async fn answer(site: &Site, peer: SocketAddr, req: hyper::Request<Incoming>) -> Reply {
    let (head, body) = req.into_parts();
    let script = match route(&site.docroot, head.uri.path()) {
        Route::Php(script) => script,
        Route::File(file) => {
            return match tokio::fs::read(&file).await {
                Ok(bytes) => {
                    let mut r = Reply::new(bytes.into());
                    r.headers_mut().insert("content-type", HeaderValue::from_static(mime(&file)));
                    r
                }
                Err(_) => plain(404, "Not found"),
            };
        }
        Route::NotFound => return plain(404, "Not found"),
    };
    let Ok(body) = Limited::new(body, MAX_BODY).collect().await else {
        return plain(413, "Request body too large");
    };

    let uri = head.uri.path_and_query().map_or("/", |p| p.as_str());
    let mut r = request(head.method.as_str(), uri, head.uri.query().unwrap_or(""), &script, &site.docroot);
    r.body = body.to_bytes().to_vec();
    r.server.push(field("REMOTE_ADDR", peer.ip().to_string()));
    r.server.push(field("REMOTE_PORT", peer.port().to_string()));
    for name in head.headers.keys() {
        let sep: &[u8] = if name == "cookie" { b"; " } else { b", " };
        let value = head.headers.get_all(name).iter().map(|v| v.as_bytes()).collect::<Vec<_>>().join(sep);
        r.headers.push(field(name.as_str(), &value));
        let var = name.as_str().to_ascii_uppercase().replace('-', "_");
        match var.as_str() {
            "PROXY" => {} // httpoxy
            "CONTENT_TYPE" | "CONTENT_LENGTH" => r.server.push(field(&var, &value)),
            _ => r.server.push(field(&format!("HTTP_{var}"), &value)),
        }
    }

    let mut reply = run(site, &r).await;
    reply.headers_mut().remove("content-length"); // hyper knows it
    reply
}

/// Run PHP, and make a reply of whatever comes back.
pub async fn run(site: &Site, request: &Request) -> Reply {
    let uri = &request.uri;
    match site.respond(request).await {
        Ok(response) => {
            let mut reply = Reply::new(response.body.into());
            *reply.status_mut() = hyper::StatusCode::from_u16(response.status).unwrap_or_default();
            for f in response.headers {
                let (name, value) = (HeaderName::from_bytes(f.name.as_bytes()), HeaderValue::from_bytes(&f.value));
                if let (Ok(name), Ok(value)) = (name, value)
                    && name != "transfer-encoding"
                {
                    reply.headers_mut().append(name, value);
                }
            }
            reply
        }
        Err(e) if e.is::<TimedOut>() => {
            eprintln!("phox: {uri}: {TimedOut}");
            plain(504, "Time limit reached")
        }
        Err(e) => {
            match e.downcast_ref::<wasmtime_wasi::I32Exit>() {
                Some(_) => eprintln!("phox: {uri}: PHP gave up"), // it has said why
                None => eprintln!("phox: {uri}: {e:?}"),
            }
            plain(500, "PHP crashed")
        }
    }
}

fn mime(file: &Path) -> &'static str {
    match file.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "html" => "text/html",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

pub async fn serve(site: Arc<Site>, listen: SocketAddr, fastcgi: bool) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!("phox: listening on {}://{}", if fastcgi { "fastcgi" } else { "http" }, listener.local_addr()?);
    loop {
        let (stream, peer) = tokio::select! {
            conn = listener.accept() => match conn { Ok(c) => c, Err(_) => continue },
            _ = tokio::signal::ctrl_c() => {
                site.sandbox.close().await;
                return Ok(());
            }
        };
        let site = site.clone();
        tokio::spawn(async move {
            if fastcgi {
                if let Err(e) = fastcgi::serve(&site, stream).await
                    && e.kind() == std::io::ErrorKind::InvalidData
                {
                    eprintln!("phox: {peer}: {e}");
                }
                return;
            }
            let service = hyper::service::service_fn(move |req| {
                let site = site.clone();
                async move { Ok::<_, Infallible>(answer(&site, peer, req).await.map(Full::new)) }
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
        });
    }
}
