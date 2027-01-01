//! curl in the box, and the parts that the box is made of.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

mod common;
use common::{Dir, Server, out, run};

/// A web server that answers every request with the headers it got.
fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let mut s = BufReader::new(s.unwrap());
            let (mut head, mut length) = (String::new(), 0);
            while s.read_line(&mut head).unwrap() > 2 {
                let line = head.lines().last().unwrap().to_lowercase();
                length = line.strip_prefix("content-length: ").map_or(length, |n| n.parse().unwrap());
            }
            s.read_exact(&mut vec![0; length]).unwrap();
            write!(s.get_mut(), "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{head}", head.len()).unwrap();
        }
    });
    port
}

#[test]
fn curl_needs_a_grant_like_everything_else() {
    let (d, port) = (Dir::new(), echo());
    let get = |url: &str| {
        format!("$c = curl_init('{url}'); curl_setopt($c, CURLOPT_RETURNTRANSFER, true); $r = curl_exec($c);
            echo $r === false ? 'error ' . curl_errno($c) : strtok($r, \"\\r\");")
    };
    let grant = format!("--allow-net=localhost:{port}");
    assert_eq!(out(&d, &[&grant], &get(&format!("http://localhost:{port}/page"))), "GET /page HTTP/1.1");
    assert_eq!(out(&d, &[], &get(&format!("http://127.0.0.1:{port}/"))), "error 7"); // could not connect
    assert_eq!(out(&d, &[&grant], &get("http://example.com/")), "error 6"); // could not resolve
    assert_eq!(out(&d, &[&grant], &get("file:///etc/passwd")), "error 37"); // could not read
}

#[test]
fn curl_can_log_in_with_a_digest() {
    let d = Dir::new();
    for algorithm in ["MD5", "SHA-256"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let (mut s, mut head) = (BufReader::new(s.unwrap()), String::new());
                while s.read_line(&mut head).unwrap() > 2 {}
                let status = if head.contains("Authorization: Digest") { "200 OK" } else { "401 Who?" };
                let ask = format!("WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\", algorithm={algorithm}");
                write!(s.get_mut(), "HTTP/1.1 {status}\r\nConnection: close\r\n{ask}\r\nContent-Length: {}\r\n\r\n{head}", head.len()).unwrap();
            }
        });
        let php = format!("
            $c = curl_init('http://127.0.0.1:{port}/page');
            curl_setopt_array($c, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPAUTH => CURLAUTH_DIGEST, CURLOPT_USERPWD => 'me:pw'));
            preg_match_all('/(\\w+)=\"?([^\",]+)/', curl_exec($c), $m);
            $v = array_combine($m[1], $m[2]);
            $h = function ($s) {{ return hash(strtolower(str_replace('-', '', '{algorithm}')), $s); }};
            echo $v['response'] === $h($h('me:r:pw') . \":n:$v[nc]:$v[cnonce]:auth:\" . $h('GET:/page')) ? 'right' : 'wrong';");
        assert_eq!(out(&d, &[&format!("--allow-net=127.0.0.1:{port}")], &php), "right");
    }
}

#[test]
fn requests_do_not_share_random_numbers() {
    let (d, port) = (Dir::new(), echo());
    // The warm-up uses curl's generator, so its state is in the snapshot.
    let s = Server::new(&d, &["--allow-net=127.0.0.1"], &format!(
        "$c = curl_init('http://127.0.0.1:{port}/');
        curl_setopt_array($c, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_POSTFIELDS => array('a' => 'b')));
        echo preg_match('/boundary=(\\S+)/', (string) curl_exec($c), $m) ? $m[1] : 'none', ' ',
            function_exists('random_int') ? random_int(0, PHP_INT_MAX) : lcg_value(), ' ', mt_rand(), ' ', uniqid(), ' ', spl_object_hash(new stdClass) ? '' : '';"
    ));
    let replies: Vec<String> = (0..4).map(|_| s.body("/")).collect();
    for i in 0..4 {
        let mut values: Vec<&str> = replies.iter().map(|r| r.split(' ').nth(i).unwrap()).collect();
        assert!(!values.contains(&"none") && !values.contains(&""), "{replies:?}");
        values.sort();
        values.dedup();
        assert_eq!(values.len(), replies.len(), "{replies:#?}");
    }
}

#[test]
fn parts_that_do_not_belong_together_are_refused() {
    let d = Dir::new();
    let default = || concat!(env!("CARGO_MANIFEST_DIR"), "/.build/box").into();
    let parts = std::path::PathBuf::from(std::env::var_os("PHOX_BOX").unwrap_or_else(default));
    let copy = d.0.join("box");
    std::fs::create_dir(&copy).unwrap();
    for part in parts.read_dir().unwrap() {
        let part = part.unwrap();
        std::os::unix::fs::symlink(part.path(), copy.join(part.file_name())).unwrap();
    }
    let arg = format!("--box={}", copy.display());
    let error = || String::from_utf8(run(&d, &[&arg], "echo 1;").stderr).unwrap();

    let mut curl = std::fs::read(parts.join("libcurl.so")).unwrap();
    let version = b"clang_";
    let at = curl.windows(version.len()).rposition(|w| w == version).unwrap();
    curl[at + version.len()] = b'1';
    std::fs::remove_file(copy.join("libcurl.so")).unwrap();
    assert!(error().contains("do not fit together"), "{}", error());
    std::fs::write(copy.join("libcurl.so"), curl).unwrap();
    assert!(error().contains("libcurl.so was built with"), "{}", error());
}
