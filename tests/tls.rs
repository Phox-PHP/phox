//! HTTPS from the box. phox does TLS, checks certificates, and reads the requests.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

mod common;
use common::{Dir, Server, defined, out};

/// Someone who signs certificates.
struct Authority(CertifiedIssuer<'static, KeyPair>);

/// A certificate and its key, in PEM.
struct Identity(String, String);

const PROVIDER: fn() -> Arc<rustls::crypto::CryptoProvider> = || Arc::new(rustls::crypto::aws_lc_rs::default_provider());

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Self(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap())
    }
    fn sign(&self, name: &str, change: impl FnOnce(&mut CertificateParams)) -> Identity {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        change(&mut params);
        Identity(params.signed_by(&key, &self.0).unwrap().pem(), key.serialize_pem())
    }
}

/// Passes on little at a time, and takes its time for it.
struct Slow(TcpStream, bool);
impl Read for Slow {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = if self.1 { buf.len().min(50) } else { buf.len() };
        self.0.read(&mut buf[..n])
    }
}
impl Write for Slow {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.1 {
            return self.0.write(buf);
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
        self.0.write(&buf[..buf.len().min(50)])
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// A web server that sends back the request, or does what the path says. It wants to see a
/// client certificate from `clients`, but also goes on without.
fn site(identity: &Identity, clients: &Authority) -> u16 {
    let chain = vec![CertificateDer::from_pem_slice(identity.0.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(identity.1.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(clients.0.der().clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), PROVIDER()).allow_unauthenticated().build().unwrap();
    let config = ServerConfig::builder_with_provider(PROVIDER()).with_safe_default_protocol_versions().unwrap();
    let config = Arc::new(config.with_client_cert_verifier(verifier).with_single_cert(chain, key).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, s) in listener.incoming().enumerate() {
            let config = config.clone();
            std::thread::spawn(move || {
                let tls = ServerConnection::new(config).unwrap();
                let s = BufReader::new(StreamOwned::new(tls, Slow(s.unwrap(), n % 2 == 1)));
                serve(s, n)
            });
        }
    });
    port
}

fn serve(mut s: BufReader<StreamOwned<ServerConnection, Slow>>, n: usize) -> io::Result<()> {
    loop {
        let (mut head, mut body) = (String::new(), vec![]);
        while s.read_line(&mut head)? > 2 {}
        if head.is_empty() {
            return Ok(());
        }
        let header = |name: &str| head.lines().find_map(|l| l.strip_prefix(name)).map(str::to_owned);
        if header("Expect: ").is_some() {
            write!(s.get_mut(), "HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        if header("Transfer-Encoding: ").is_some() {
            loop {
                let mut size = String::new();
                s.read_line(&mut size)?;
                let size = usize::from_str_radix(size.trim(), 16).unwrap();
                let mut chunk = vec![0; size + 2];
                s.read_exact(&mut chunk)?;
                body.extend_from_slice(&chunk[..size]);
                if size == 0 {
                    break;
                }
            }
        } else {
            body.resize(header("Content-Length: ").map_or(0, |n| n.parse().unwrap()), 0);
            s.read_exact(&mut body)?;
        }
        let path = head.split(' ').nth(1).unwrap().to_owned();
        let client = s.get_ref().conn.peer_certificates().is_some();
        let reply = match path.strip_prefix("/bytes/") {
            Some(n) => pattern(n.parse().unwrap()),
            None => [format!("connection {n}, client {client}, {} bytes\n{head}", body.len()).as_bytes(), &body].concat(),
        };
        write!(s.get_mut(), "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", reply.len())?;
        if path == "/cut" {
            s.get_mut().write_all(&reply[..9])?;
            s.get_mut().flush()?;
            return Ok(()); // without a goodbye
        }
        s.get_mut().write_all(&reply)?;
        s.get_mut().flush()?;
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * i >> 7) as u8 % 26 + b'a').collect()
}

/// A site at https://localhost that phox trusts.
struct Setup {
    d: Dir,
    authority: Authority,
    port: u16,
}

impl Setup {
    fn new() -> Self {
        let (d, authority) = (Dir::new(), Authority::new());
        std::fs::write(d.path("authorities.pem"), authority.0.pem()).unwrap();
        let identity = authority.sign("localhost", |_| {});
        let public = KeyPair::from_pem(&identity.1).unwrap().public_key_pem();
        std::fs::write(d.path("app/public.pem"), public).unwrap();
        let port = site(&identity, &authority);
        Self { d, authority, port }
    }
    fn grant(&self) -> String {
        format!("--allow-net=https://localhost:{}", self.port)
    }
    /// What curl says about a page of this site, with these options.
    fn get(&self, args: &[&str], path: &str, options: &str) -> String {
        out(&self.d, args, &get(&format!("https://localhost:{}{path}", self.port), options))
    }
}

/// Old versions of PHP have no names for these, but pass the numbers on.
const NAMES: &str = "foreach (array('CURL_SSLVERSION_TLSv1_0' => 4, 'CURL_SSLVERSION_TLSv1_3' => 7,
    'CURL_SSLVERSION_MAX_TLSv1_1' => 5 << 16, 'CURL_SSLVERSION_MAX_TLSv1_2' => 6 << 16) as $name => $number) {
        defined($name) or define($name, $number);
    }";

fn get(url: &str, options: &str) -> String {
    format!(
        "{NAMES} $c = curl_init('{url}');
        curl_setopt_array($c, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20, {options})) or exit('bad option');
        $r = curl_exec($c);
        echo $r === false ? 'error ' . curl_errno($c) . ': ' . curl_error($c) : $r;"
    )
}

#[test]
fn a_site_is_reached_over_tls() {
    let s = Setup::new();
    let reply = s.get(&[&s.grant()], "/page?a=b", "");
    assert!(reply.contains("client false") && reply.contains("GET /page?a=b HTTP/1.1"), "{reply}");
    // Or with a grant for anything that may be said there.
    assert!(s.get(&[&format!("--allow-net=localhost:{}", s.port)], "/", "").contains("GET / HTTP/1.1"));
    assert!(s.get(&["--allow-net=https://localhost"], "/", "").starts_with("error 7:")); // another port
    let wrong = format!("--allow-net=http://localhost:{}", s.port);
    let reply = s.get(&[&wrong], "/", "");
    assert!(reply.starts_with("error 35: PHP is not allowed to reach https://localhost"), "{reply}");
}

#[test]
fn bytes_arrive_as_they_were_sent() {
    let s = Setup::new();
    let n = 3_000_001;
    std::fs::write(s.d.path("app/body"), pattern(n)).unwrap();
    // Every second connection is a slow one.
    let php = format!(
        "$body = file_get_contents(__DIR__ . '/body'); $url = 'https://localhost:{}';
        $m = curl_multi_init();
        foreach (array('/bytes/{n}', '/bytes/60000', '/', '/', '/bytes/1', '/') as $i => $path) {{
            $c[$i] = curl_init($url . $path);
            curl_setopt_array($c[$i], array(CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20));
            curl_multi_add_handle($m, $c[$i]);
        }}
        curl_setopt($c[2], CURLOPT_POSTFIELDS, $body);
        curl_setopt_array($c[3], array(CURLOPT_UPLOAD => true, CURLOPT_INFILE => fopen('php://memory', 'w+')));
        $f = fopen('php://memory', 'w+'); fwrite($f, substr($body, 0, 90000)); rewind($f);
        curl_setopt($c[3], CURLOPT_INFILE, $f); // no size, so it comes in chunks
        do {{ curl_multi_exec($m, $running); curl_multi_select($m); }} while ($running);
        $r = array_map('curl_multi_getcontent', $c);
        var_dump($r[0] === $body, $r[1] === substr($body, 0, 60000), substr($r[2], -1 - strlen($body)) === \"\\n\" . $body,
            strpos($r[3], 'chunked') && substr($r[3], -90001) === \"\\n\" . substr($body, 0, 90000),
            $r[4] === 'a', strpos($r[5], 'GET / ') !== false);
        echo implode(' ', array_map('curl_error', $c));",
        s.port
    );
    assert_eq!(out(&s.d, &[&s.grant()], &php).trim(), "bool(true)\n".repeat(6).trim());
}

#[test]
fn a_connection_serves_several_requests() {
    let s = Setup::new();
    let php = get(&format!("https://localhost:{}/1", s.port), "")
        + "curl_setopt($c, CURLOPT_POSTFIELDS, 'x'); curl_exec($c);
        $url = curl_getinfo($c, CURLINFO_EFFECTIVE_URL);
        curl_setopt_array($c, array(CURLOPT_URL => $url, CURLOPT_HTTPGET => true));
        // curl also counts its connections, but PHP 5.3 does not ask it.
        echo curl_exec($c), defined('CURLINFO_NUM_CONNECTS') ? curl_getinfo($c, CURLINFO_NUM_CONNECTS) : 0;";
    let reply = out(&s.d, &[&s.grant()], &php);
    assert!(reply.matches("connection 0").count() == 2 && reply.ends_with('0'), "{reply}");
}

#[test]
fn a_certificate_has_to_be_good() {
    let s = Setup::new();
    let other = Authority::new();
    let expired = s.authority.sign("localhost", |p| p.not_after = rcgen::date_time_ymd(2020, 1, 1));
    let wrong_name = s.authority.sign("other.example", |_| {});
    let unknown = other.sign("localhost", |_| {});
    let unchecked = "CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0";
    for (identity, error) in [(expired, "expired"), (wrong_name, "is for other.example"), (unknown, "not signed by")] {
        let site = Setup { port: site(&identity, &s.authority), d: Dir::new(), authority: Authority::new() };
        std::fs::copy(s.d.path("authorities.pem"), site.d.path("authorities.pem")).unwrap();
        let (grant, insecure) = (site.grant(), "--allow-insecure-tls=localhost");
        let refused = |reply: String| {
            assert!(reply.starts_with("error 60:") && reply.contains(error), "{reply}");
            reply
        };
        refused(site.get(&[&grant], "/", ""));
        // It takes two to skip the check.
        assert!(refused(site.get(&[&grant], "/", unchecked)).contains("--allow-insecure-tls localhost"));
        refused(site.get(&[&grant, insecure], "/", ""));
        refused(site.get(&[&grant, "--allow-insecure-tls=other.example"], "/", unchecked));
        assert!(site.get(&[&grant, insecure], "/", unchecked).contains("GET / HTTP/1.1"));
        // Without one of the two checks, the other is still there.
        let reply = site.get(&[&grant, insecure], "/", "CURLOPT_SSL_VERIFYHOST => 0");
        assert_eq!(reply.contains("GET /"), error == "is for other.example", "{reply}");
    }
}

#[test]
fn apps_can_bring_their_own_authorities() {
    let s = Setup::new();
    std::fs::rename(s.d.path("authorities.pem"), s.d.path("app/ca.pem")).unwrap();
    std::fs::create_dir(s.d.path("app/certs")).unwrap();
    std::fs::copy(s.d.path("app/ca.pem"), s.d.path("app/certs/one.pem")).unwrap();
    std::fs::write(s.d.path("app/other.pem"), Authority::new().0.pem()).unwrap();
    std::fs::write(s.d.path("app/empty.pem"), "nothing").unwrap();
    let get = |options: &str| s.get(&[&s.grant()], "/", options);
    for good in [
        "CURLOPT_CAINFO => __DIR__ . '/ca.pem'",
        "CURLOPT_CAINFO_BLOB => file_get_contents(__DIR__ . '/ca.pem')",
        "CURLOPT_CAPATH => __DIR__ . '/certs'",
    ] {
        if good.contains("_BLOB") && !defined("CURLOPT_CAINFO_BLOB") {
            continue;
        }
        let reply = get(good);
        assert!(reply.contains("GET / HTTP/1.1"), "{good}: {reply}");
    }
    assert!(get("CURLOPT_CAINFO => __DIR__ . '/other.pem'").starts_with("error 60:"));
    assert!(get("CURLOPT_CAINFO => __DIR__ . '/empty.pem'").starts_with("error 77:"));
    assert!(get("CURLOPT_CAINFO => '/etc/ssl/cert.pem'").starts_with("error 77: cannot read"));
    std::fs::write(s.d.path("authorities.pem"), "nothing").unwrap();
    let reply = get("");
    assert!(reply.starts_with("error 77: phox found no certificate authorities"), "{reply}");
    let reply = out(&s.d, &[&s.grant(), &format!("--ini=curl.cainfo={}", s.d.path("app/ca.pem"))],
        &common_get(s.port));
    assert!(reply.contains("GET / HTTP/1.1"), "{reply}");

    // A server that made its own certificate, and the app or the system has a copy.
    let key = KeyPair::generate().unwrap();
    let authority = IsCa::Ca(BasicConstraints::Unconstrained);
    for (name, is_ca) in [("localhost", &authority), ("localhost", &IsCa::NoCa), ("x", &authority)] {
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        params.is_ca = is_ca.clone();
        let pem = params.self_signed(&key).unwrap().pem();
        std::fs::write(s.d.path("app/copy.pem"), &pem).unwrap();
        std::fs::write(s.d.path("authorities.pem"), &pem).unwrap();
        let port = site(&Identity(pem, key.serialize_pem()), &s.authority);
        for (options, good) in [
            ("CURLOPT_CAINFO => __DIR__ . '/copy.pem'", name == "localhost"),
            ("", name == "localhost"),
            ("CURLOPT_CAINFO => __DIR__ . '/ca.pem'", false),
        ] {
            let reply = out(&s.d, &[&format!("--allow-net=https://localhost:{port}")],
                &self::get(&format!("https://localhost:{port}/"), options));
            assert_eq!(reply.contains("GET / HTTP/1.1"), good, "{name} {options}: {reply}");
            assert!(good || reply.starts_with("error 60: the certificate of localhost is"), "{reply}");
        }
    }
}

fn common_get(port: u16) -> String {
    get(&format!("https://localhost:{port}/"), "")
}

#[test]
fn curl_can_show_who_it_is() {
    let s = Setup::new();
    let Identity(cert, key) = s.authority.sign("client", |_| {});
    std::fs::write(s.d.path("app/cert.pem"), &cert).unwrap();
    std::fs::write(s.d.path("app/key.pem"), &key).unwrap();
    std::fs::write(s.d.path("app/both.pem"), format!("{key}{cert}")).unwrap();
    std::fs::write(s.d.path("app/other.pem"), KeyPair::generate().unwrap().serialize_pem()).unwrap();
    let locked = std::process::Command::new("openssl")
        .args(["pkcs8", "-topk8", "-passout", "pass:pw", "-in", &s.d.path("app/key.pem"), "-out", &s.d.path("app/locked.pem")])
        .status();
    assert!(locked.unwrap().success());
    let get = |options: &str| s.get(&[&s.grant()], "/", options);
    for good in [
        "CURLOPT_SSLCERT => __DIR__ . '/cert.pem', CURLOPT_SSLKEY => __DIR__ . '/key.pem'",
        "CURLOPT_SSLCERT => __DIR__ . '/both.pem'",
        "CURLOPT_SSLCERT => __DIR__ . '/cert.pem', CURLOPT_SSLKEY => __DIR__ . '/locked.pem', CURLOPT_KEYPASSWD => 'pw'",
        "CURLOPT_SSLCERT_BLOB => file_get_contents(__DIR__ . '/cert.pem'), CURLOPT_SSLKEY_BLOB => file_get_contents(__DIR__ . '/key.pem')",
    ] {
        if good.contains("_BLOB") && !defined("CURLOPT_SSLCERT_BLOB") {
            continue;
        }
        let reply = get(good);
        assert!(reply.contains("client true"), "{good}: {reply}");
    }
    for bad in [
        "CURLOPT_SSLCERT => __DIR__ . '/cert.pem'",
        "CURLOPT_SSLCERT => __DIR__ . '/cert.pem', CURLOPT_SSLKEY => __DIR__ . '/other.pem'",
        "CURLOPT_SSLCERT => __DIR__ . '/cert.pem', CURLOPT_SSLKEY => __DIR__ . '/locked.pem', CURLOPT_KEYPASSWD => 'no'",
        "CURLOPT_SSLCERT => __DIR__ . '/cert.pem', CURLOPT_SSLKEY => __DIR__ . '/locked.pem'",
    ] {
        let reply = get(bad);
        assert!(reply.starts_with("error 58:"), "{bad}: {reply}");
    }
}

#[test]
fn other_options_for_tls() {
    let s = Setup::new();
    let info = |options: &str, more: &str| {
        out(&s.d, &[&s.grant()], &(common_get(s.port).replace("CURLOPT_TIMEOUT => 20,", &format!("CURLOPT_TIMEOUT => 20, {options},")) + more))
    };
    let verbose = |options: &str| info(&format!("CURLOPT_VERBOSE => true, {options}"), "");
    assert!(verbose("CURLOPT_SSLVERSION => CURL_SSLVERSION_MAX_TLSv1_2").contains("using TLSv1.2 / "));
    assert!(verbose("CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_3").contains("using TLSv1.3 / "));
    if defined("CURLOPT_SSL_EC_CURVES") {
        assert!(verbose("CURLOPT_SSL_EC_CURVES => 'P-384'").contains(" / secp384r1, "));
    }
    if defined("CURLOPT_TLS13_CIPHERS") {
        assert!(verbose("CURLOPT_TLS13_CIPHERS => 'TLS_CHACHA20_POLY1305_SHA256'").contains(" / TLS_CHACHA20_POLY1305_SHA256 / "));
    }
    assert!(verbose("CURLOPT_SSL_CIPHER_LIST => 'ECDHE-ECDSA-AES128-GCM-SHA256', CURLOPT_SSLVERSION => CURL_SSLVERSION_MAX_TLSv1_2")
        .contains(" / TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 / "));
    // What plugins copy from each other.
    assert!(info("CURLOPT_SSL_CIPHER_LIST => 'DEFAULT@SECLEVEL=1'", "").contains("GET / "));
    assert!(info("CURLOPT_SSLVERSION => CURL_SSLVERSION_MAX_TLSv1_1", "").starts_with("error 35:"));
    assert!(info("CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_TLSv1_1", "").starts_with("error 35: TLS 1.2 is the oldest"));
    assert!(info("CURLOPT_CERTINFO => true", "$all = curl_getinfo($c, CURLINFO_CERTINFO); echo $all[0]['Cert'];").contains("BEGIN CERTIFICATE"));
    let pin = "base64_encode(hash('sha256', base64_decode(preg_replace('/-.*-|\\s/', '', file_get_contents(__DIR__ . '/public.pem'))), true))";
    if defined("CURLOPT_PINNEDPUBLICKEY") {
        assert!(info(&format!("CURLOPT_PINNEDPUBLICKEY => 'sha256//AAAA;sha256//' . {pin}"), "").contains("GET / "));
        assert!(info("CURLOPT_PINNEDPUBLICKEY => 'sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='", "").starts_with("error 90:"));
    }
    assert!(s.get(&[&s.grant()], "/cut", "").starts_with("error 56:"));
}

#[test]
fn a_grant_for_a_site_is_not_for_its_neighbours() {
    let s = Setup::new();
    let get = |options: &str| s.get(&[&s.grant()], "/", options);
    // curl goes to the right address, and then asks for someone else.
    let reply = get("CURLOPT_HTTPHEADER => array('Host: evil.example')");
    assert!(reply.contains("error 55: the Host header says \"evil.example\"") && reply.contains("phox: refused:"), "{reply}");
    if defined("CURLOPT_REQUEST_TARGET") {
        assert!(get("CURLOPT_REQUEST_TARGET => 'https://evil.example/'").contains("error 55:"));
    }
    assert!(get("CURLOPT_CUSTOMREQUEST => \"GET / HTTP/1.1\\r\\nHost: evil.example\\r\\n\\r\\nGET\"").contains("error 55:"));
    assert!(get("CURLOPT_HTTPHEADER => array('Upgrade: websocket')").contains("error 55:"));
    if defined("CURLOPT_CONNECT_TO") {
        let reply = out(&s.d, &[&s.grant()], &self::get(&format!("https://evil.example:{}/", s.port),
            &format!("CURLOPT_CONNECT_TO => array('::localhost:{}')", s.port)));
        assert!(reply.starts_with("error 35: PHP is not allowed to reach https://evil.example"), "{reply}");
    }
    // PHP speaks for itself, without TLS, as it would to a database.
    let raw = |port: u16, grant: &str, text: &str| {
        out(&s.d, &[grant], &format!(
            "$f = stream_socket_client('tcp://127.0.0.1:{port}'); var_dump((bool) @fwrite($f, {text}));
            var_dump(stream_get_contents($f));"))
    };
    let reply = raw(s.port, &s.grant(), "\"GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n\"");
    assert!(reply.contains("bool(false)") && reply.contains("string(0)"), "{reply}");
    assert!(reply.contains("phox: refused:"), "{reply}");
}

#[test]
fn it_works_in_clones_and_after_a_warm_up_that_tried() {
    let s = Setup::new();
    let server = Server::new(&s.d, &[&s.grant()], &common_get(s.port));
    for _ in 0..3 {
        assert!(server.body("/").contains("GET / HTTP/1.1"), "{}", server.body("/"));
    }
}
