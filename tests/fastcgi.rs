//! phox in the place of PHP-FPM, as a web server sees it.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

mod common;
use common::{Dir, Server};

const KEEP: u8 = 1;

/// The web server's side of a connection.
struct Client(TcpStream);

impl Client {
    fn new(s: &Server) -> Self {
        let stream = s.connect();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        Self(stream)
    }

    fn send(&mut self, kind: u8, id: u16, content: &[u8]) {
        let ([id1, id0], [length1, length0]) = (id.to_be_bytes(), (content.len() as u16).to_be_bytes());
        // With padding, as web servers do it.
        let record = [&[1, kind, id1, id0, length1, length0, 3, 0], content, b"pad"].concat();
        self.0.write_all(&record).unwrap();
    }

    fn start(&mut self, id: u16, flags: u8, params: &[(&str, &str)], body: &[u8]) {
        self.send(1, id, &[0, 1, flags, 0, 0, 0, 0, 0]);
        let mut pairs = vec![];
        for (name, value) in params {
            pairs.push(name.len() as u8);
            pairs.extend((value.len() as u32 | 1 << 31).to_be_bytes());
            pairs.extend([name.as_bytes(), value.as_bytes()].concat());
        }
        for (kind, content) in [(4, &pairs[..]), (5, body)] {
            content.chunks(60_000).for_each(|c| self.send(kind, id, c));
            self.send(kind, id, b"");
        }
    }

    /// The next record: its kind, its request and its content.
    fn record(&mut self) -> (u8, u16, Vec<u8>) {
        let mut head = [0; 8];
        self.0.read_exact(&mut head).unwrap();
        let mut content = vec![0; u16::from_be_bytes([head[4], head[5]]) as usize + head[6] as usize];
        self.0.read_exact(&mut content).unwrap();
        content.truncate(content.len() - head[6] as usize);
        (head[1], u16::from_be_bytes([head[2], head[3]]), content)
    }

    /// The whole answer to a request.
    fn answer(&mut self, id: u16) -> String {
        let mut answer = vec![];
        loop {
            match self.record() {
                (6, from, content) if from == id => answer.extend(content),
                (3, from, content) if from == id => {
                    assert_eq!(content[4], 0, "the request was not completed");
                    return String::from_utf8(answer).unwrap();
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn is_closed(&mut self) -> bool {
        matches!(self.0.read(&mut [0]), Ok(0))
    }
}

/// What a web server sends for a URL that the front page answers.
fn front<'a>(d: &Dir, uri: &'a str) -> Vec<(&'static str, String, &'a str)> {
    vec![("SCRIPT_FILENAME", d.path("app/public/index.php"), ""), ("DOCUMENT_ROOT", d.path("app/public"), ""), ("REQUEST_URI", String::new(), uri)]
}

/// Asks for the front page with these parameters too, on a connection of its own.
fn ask(s: &Server, d: &Dir, uri: &str, more: &[(&str, &str)], body: &[u8]) -> String {
    let front = front(d, uri);
    let mut params = vec![("REQUEST_METHOD", "GET"), ("SCRIPT_NAME", "/index.php")];
    params.extend(front.iter().map(|(name, path, text)| (*name, if path.is_empty() { text } else { path.as_str() })));
    params.extend(more);
    let mut c = Client::new(s);
    c.start(1, 0, &params, body);
    let answer = c.answer(1);
    assert!(c.is_closed());
    answer
}

fn body(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").unwrap().1
}

#[test]
fn php_sees_what_the_web_server_says() {
    let d = Dir::new();
    let s = Server::new(&d, &["--fastcgi"], "
        $names = explode(',', isset($_GET['show']) ? $_GET['show'] : '');
        $values = array();
        foreach ($names as $name) $values[] = isset($_SERVER[$name]) ? $_SERVER[$name] : null;
        echo json_encode($values), json_encode($_POST), json_encode($_COOKIE), isset($_GET['raw']) ? bin2hex($_GET['raw']) : '';");

    let show = |query: &str, more: &[(&str, &str)], content: &[u8]| {
        let answer = ask(&s, &d, "/a", &[&[("QUERY_STRING", query)], more].concat(), content);
        assert!(!answer.contains("Status"), "{answer}"); // it is 200
        body(&answer).replace("\\/", "/")
    };
    let visitor = [("REMOTE_ADDR", "192.0.2.7"), ("HTTPS", "on"), ("PATH_INFO", "/x"), ("SERVER_NAME", "example.com"), ("HTTP_X_A", "b")];
    assert_eq!(
        show("show=REMOTE_ADDR,HTTPS,PATH_INFO,SERVER_NAME,HTTP_X_A,REQUEST_URI,SCRIPT_NAME,PHP_SELF", &visitor, b""),
        r#"["192.0.2.7","on","/x","example.com","b","/a","/index.php","/index.php/x"][][]"#
    );
    let form = [("REQUEST_METHOD", "POST"), ("CONTENT_TYPE", "application/x-www-form-urlencoded"), ("CONTENT_LENGTH", "7"), ("HTTP_COOKIE", "c=d; e=f")];
    assert_eq!(show("show=REQUEST_METHOD", &form, b"a=b&c=d"), r#"["POST"]{"a":"b","c":"d"}{"c":"d","e":"f"}"#);
    assert_eq!(show("raw=ώ%20x", &[], b""), "[null][][]cf8e2078");
    // httpoxy, and a way to change PHP's settings that PHP-FPM has.
    assert_eq!(show("show=HTTP_PROXY,PHP_VALUE", &[("HTTP_PROXY", "evil"), ("PHP_VALUE", "auto_prepend_file=/etc/passwd")], b""), "[null,null][][]");
    // Paths are those that PHP can open, not those of the web server.
    let elsewhere = [("DOCUMENT_ROOT", "/srv/www"), ("SCRIPT_FILENAME", "/srv/www/index.php"), ("PATH_TRANSLATED", "/srv/www/x")];
    assert_eq!(
        show("show=DOCUMENT_ROOT,SCRIPT_FILENAME,PATH_TRANSLATED", &elsewhere, b""),
        format!(r#"["{}","{}",null][][]"#, d.path("app/public"), d.path("app/public/index.php"))
    );
}

#[test]
fn only_php_files_in_the_document_root_run() {
    let d = Dir::new();
    let write = |path: &str| std::fs::write(d.path(path), "<?php echo 'ran';").unwrap();
    for dir in ["app/public/.git", "app/public/sub", "app/public2"] {
        std::fs::create_dir(d.path(dir)).unwrap();
    }
    for file in ["app/public/sub/a.php", "app/public/a.jpg", "app/public/.git/a.php", "app/a.php", "app/public2/a.php"] {
        write(file);
    }
    std::os::unix::fs::symlink(d.path("app/a.php"), d.path("app/public/link.php")).unwrap();
    let s = Server::new(&d, &["--fastcgi"], "echo 'front';");

    let root = d.path("app/public");
    let run = |root: &str, script: &str| ask(&s, &d, "/", &[("DOCUMENT_ROOT", root), ("SCRIPT_FILENAME", script)], b"");
    assert_eq!(body(&run(&root, &format!("{root}/sub/a.php"))), "ran");
    assert_eq!(body(&run("/srv", "/srv/sub/a.php")), "ran");
    assert_eq!(body(&run("", &format!("{root}/sub/a.php"))), "ran");

    let inside = ["a.jpg", "a.jpg/x.php", ".git/a.php", "link.php", "../a.php", "sub/../../a.php", "none.php", "sub", ""];
    let mut refused: Vec<(&str, String)> = inside.iter().map(|file| (&root[..], format!("{root}/{file}"))).collect();
    refused.extend(inside.iter().map(|file| ("/srv", format!("/srv/{file}"))));
    refused.extend([("/", d.path("app/a.php")), (&root[..], d.path("app/public2/a.php")), (&root[..], d.path("secret.txt"))]);
    refused.extend(["", "index.php", "/index.php", "/etc/passwd"].map(|file| ("", file.to_owned())));
    for (root, script) in refused {
        assert!(run(root, &script).starts_with("Status: 404 Not Found\r\n"), "{root} {script}");
    }
}

#[test]
fn answers_have_a_status_and_a_length() {
    let d = Dir::new();
    let s = Server::new(&d, &["--fastcgi", "--timeout=1"], "
        switch (strtok($_SERVER['REQUEST_URI'], '?')) {
            case '/cookies': header('Set-Cookie: a=1'); header('Set-Cookie: b=2', false); header('Content-Length: 1'); echo 'two'; break;
            case '/cgi': header('Status: 410 Gone'); echo 'gone'; break;
            case '/304': header('X', true, 304); break;
            case '/head': header('Content-Length: 1234'); break;
            case '/loop': while (true);
        }");
    let head = |uri: &str, method: &str| {
        let answer = ask(&s, &d, uri, &[("REQUEST_METHOD", method)], b"");
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let mut lines: Vec<_> = head.split("\r\n").filter(|l| !l.starts_with("content-type") && !l.starts_with("x-powered-by")).collect();
        lines.sort();
        format!("{} | {body}", lines.join(" | "))
    };
    assert_eq!(head("/cookies", "GET"), "content-length: 3 | set-cookie: a=1 | set-cookie: b=2 | two");
    assert_eq!(head("/cgi", "GET"), "Status: 410 Gone | content-length: 4 | gone");
    assert_eq!(head("/304", "GET"), "Status: 304 Not Modified | ");
    assert_eq!(head("/head", "HEAD"), "content-length: 1234 | ");
    assert!(head("/loop", "GET").starts_with("Status: 504 Gateway Timeout | "));
}

#[test]
fn bodies_may_be_large_but_not_too_large() {
    let d = Dir::new();
    // PHP puts more than 2 MB into a temporary file.
    let s = Server::new(&d, &["--fastcgi", "--allow-tmp"], "$body = file_get_contents('php://input'); echo md5($body) === md5(str_repeat('x', strlen($body))) ? $body : 'broken';");
    let form = [("REQUEST_METHOD", "POST"), ("CONTENT_TYPE", "text/plain")];
    let large = vec![b'x'; 3_000_001];
    assert!(body(&ask(&s, &d, "/", &form, &large)).as_bytes() == large);
    assert!(ask(&s, &d, "/", &form, &vec![b'x'; (32 << 20) + 1]).starts_with("Status: 413 "));
    assert!(ask(&s, &d, "/", &[("HTTP_X", &"x".repeat(4 << 20))], b"").starts_with("Status: 431 "));
}

#[test]
fn a_connection_can_be_used_again() {
    let d = Dir::new();
    let s = Server::new(&d, &["--fastcgi", "--timeout=10"], "if (isset($_GET['loop'])) while (true); echo 'hello';");
    let (root, file) = (d.path("app/public"), d.path("app/public/index.php"));
    let front = [("REQUEST_METHOD", "GET"), ("DOCUMENT_ROOT", &root[..]), ("SCRIPT_FILENAME", &file[..])];
    let slow = [&front[..], &[("QUERY_STRING", "loop")]].concat();

    let mut c = Client::new(&s);
    c.start(1, KEEP, &front, b"");
    assert_eq!(body(&c.answer(1)), "hello");
    c.start(258, KEEP, &front, b"");
    assert_eq!(body(&c.answer(258)), "hello");

    // The web server gives up on a request.
    let start = Instant::now();
    c.start(1, KEEP, &slow, b"");
    std::thread::sleep(Duration::from_millis(200));
    c.send(2, 1, b"");
    assert_eq!(c.answer(1), "");
    assert!(start.elapsed() < Duration::from_secs(5));

    // Things that phox cannot do, which it has to say.
    c.send(9, 0, b"\x0f\x00FCGI_MPXS_CONNS\x0e\x00FCGI_MAX_CONNS");
    assert_eq!(c.record(), (10, 0, b"\x0f\x01FCGI_MPXS_CONNS0".to_vec()));
    c.send(99, 0, b"");
    assert_eq!(c.record(), (11, 0, vec![99, 0, 0, 0, 0, 0, 0, 0]));
    c.send(1, 5, &[0, 3, KEEP, 0, 0, 0, 0, 0]);
    assert_eq!(c.record(), (3, 5, vec![0, 0, 0, 0, 3, 0, 0, 0]));
    c.send(1, 1, &[0, 1, 0, 0, 0, 0, 0, 0]);
    c.send(1, 2, &[0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(c.record(), (3, 2, vec![0, 0, 0, 0, 1, 0, 0, 0]));
}

#[test]
fn php_ends_when_the_web_server_hangs_up() {
    let d = Dir::new();
    let rw = d.path("rw");
    std::fs::create_dir(&rw).unwrap();
    let s = Server::new(&d, &["--fastcgi", "--allow-write", &rw], &format!(
        "if (isset($_GET['wait'])) {{ touch('{rw}/started'); usleep(1000000); touch('{rw}/finished'); }}"));
    let (root, file) = (d.path("app/public"), d.path("app/public/index.php"));
    let mut c = Client::new(&s);
    c.start(1, 0, &[("DOCUMENT_ROOT", &root), ("SCRIPT_FILENAME", &file), ("QUERY_STRING", "wait")], b"");
    std::thread::sleep(Duration::from_millis(500));
    drop(c);
    std::thread::sleep(Duration::from_millis(1500));
    assert!(std::fs::exists(d.path("rw/started")).unwrap());
    assert!(!std::fs::exists(d.path("rw/finished")).unwrap());
}

#[test]
fn http_is_not_fastcgi() {
    let d = Dir::new();
    let s = Server::new(&d, &["--fastcgi"], "echo 'front';");
    assert_eq!(s.get("/"), "");
    // The connection ends before the log says why.
    let start = Instant::now();
    while !s.log().contains("this is not FastCGI") {
        assert!(start.elapsed() < Duration::from_secs(10), "{}", s.log());
        std::thread::sleep(Duration::from_millis(20));
    }
}
