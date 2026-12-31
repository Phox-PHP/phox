//! Attack the box from the inside, through the real binary. Needs .build/php.wasm.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("phox-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(dir.join("app/public")).unwrap();
        std::fs::write(dir.join("secret.txt"), "TOP SECRET").unwrap();
        Self(dir.canonicalize().unwrap())
    }
    fn path(&self, p: &str) -> String {
        self.0.join(p).to_str().unwrap().to_owned()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Dir, args: &[&str], php: &str) -> Output {
    let script = dir.path("app/test.php");
    std::fs::write(&script, format!("<?php {php}")).unwrap();
    Command::new(env!("CARGO_BIN_EXE_phox")).arg("run").args(args).arg(script).env("TOKEN", "t0k3n").output().unwrap()
}
fn out(dir: &Dir, args: &[&str], php: &str) -> String {
    let o = run(dir, args, php);
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

struct Server(Child, String);
impl Server {
    fn new(dir: &Dir, args: &[&str], php: &str) -> Self {
        std::fs::write(dir.path("app/public/index.php"), format!("<?php {php}")).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_phox"))
            .args(["serve", "--listen", "127.0.0.1:0", "--warmup", "/", "--warmup", "/", "--app", &dir.path("app")])
            .args(args)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let addr = loop {
            let line = lines.next().expect("phox did not start").unwrap();
            if let Some((_, addr)) = line.split_once("http://") {
                break addr.to_owned();
            }
        };
        std::thread::spawn(move || lines.for_each(drop));
        Self(child, addr)
    }
    fn get(&self, path: &str) -> String {
        let mut s = TcpStream::connect(&self.1).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nhost: x\r\nproxy: evil\r\nconnection: close\r\n\r\n").unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        r
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn files_outside_the_grants_do_not_exist() {
    let d = Dir::new();
    std::os::unix::fs::symlink(d.path("secret.txt"), d.path("app/link")).unwrap();
    let secret = d.path("secret.txt");
    let r = out(&d, &[], &format!(
        "foreach (['{secret}', __DIR__.'/../secret.txt', __DIR__.'/link', '/etc/passwd', '/proc/self/environ',
            'php://filter/read=string.rot13/resource={secret}', 'file://{secret}'] as $f) echo var_export(@file_get_contents($f), true), ' ';
         var_dump(@file_put_contents(__DIR__.'/new', 'x'), @symlink('{secret}', __DIR__.'/l2'), @rename(__FILE__, '/x'), @unlink(__FILE__));"
    ));
    assert_eq!(r, "false false false false false false false bool(false)\nbool(false)\nbool(false)\nbool(false)\n");
}

#[test]
fn a_write_grant_covers_its_directory_only() {
    let d = Dir::new();
    std::fs::create_dir(d.path("rw")).unwrap();
    let rw = d.path("rw");
    let r = out(&d, &["--allow-write", &rw], &format!(
        "echo @file_put_contents('{rw}/a', 'abc'), var_export(@file_put_contents('{rw}/../b', 'x'), true), var_export(@file_put_contents(__DIR__.'/c', 'x'), true);"));
    assert_eq!(r, "3falsefalse");
    assert_eq!(std::fs::read_to_string(d.path("rw/a")).unwrap(), "abc");
}

#[test]
fn no_processes() {
    let d = Dir::new();
    let r = out(&d, &[], "foreach (['shell_exec', 'exec', 'system', 'passthru'] as $f) echo @$f('id') ?: '-'; echo @popen('id', 'r') ? 'yes' : '-', function_exists('proc_open') ? 'yes' : '-', extension_loaded('ffi') ? 'yes' : '-';");
    assert_eq!(r, "-------");
}

#[test]
fn connections_need_a_grant_for_that_host_and_port() {
    let d = Dir::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let _ = s.unwrap().write_all(b"hi");
        }
    });
    let php = |host: &str| format!("$s = @fsockopen('{host}', {port}, $e, $m, 2); echo $s ? stream_get_contents($s) : 'no';");
    let grant = |g: String| format!("--allow-net={g}");
    assert_eq!(out(&d, &[], &php("127.0.0.1")), "no");
    assert_eq!(out(&d, &[], &php("localhost")), "no");
    assert_eq!(out(&d, &[&grant(format!("127.0.0.1:{port}"))], &php("127.0.0.1")), "hi");
    assert_eq!(out(&d, &[&grant(format!("127.0.0.1:{}", port ^ 1))], &php("127.0.0.1")), "no");
    assert_eq!(out(&d, &[&grant(format!("localhost:{port}"))], &php("localhost")), "hi");
    // The name was granted, not everything that happens to share its address.
    assert_eq!(out(&d, &[&grant(format!("localhost:{port}"))], &php("127.0.0.1")), "no");
    assert_eq!(out(&d, &["--allow-net=127.0.0.1"], "echo @stream_socket_server('tcp://127.0.0.1:0') ? 'listening' : 'no', @stream_socket_client('udp://127.0.0.1:53') ? 'udp' : 'no';"), "nono");
}

#[test]
fn the_environment_is_private() {
    let d = Dir::new();
    assert_eq!(out(&d, &[], "echo json_encode([getenv(), getenv('TOKEN')]);"), "[[],false]");
    assert_eq!(out(&d, &["--allow-env=TOKEN"], "echo json_encode(getenv());"), r#"{"TOKEN":"t0k3n"}"#);
}

#[test]
fn runaway_scripts_end() {
    let d = Dir::new();
    let cases = [
        ("--timeout=0.5", "while (true);"),
        ("--timeout=0.5", "set_time_limit(100); while (true);"),
        ("--timeout=0.5", "sleep(100);"),
        ("--timeout=0.5", "ini_set('pcre.backtrack_limit', PHP_INT_MAX); preg_match('/^(a+)+$/', str_repeat('a', 40).'b');"),
        ("--timeout=20", "set_time_limit(1); while (true);"),
    ];
    run(&d, &[], ""); // compiles PHP if nothing has yet, which is not part of the limit
    for (arg, php) in cases {
        let start = Instant::now();
        assert_eq!(run(&d, &[arg], php).status.code(), Some(124), "{php}");
        assert!(start.elapsed() < Duration::from_secs(10), "{php}");
    }
    assert_eq!(run(&d, &[], "$a = []; while (true) $a[] = str_repeat('x', 1 << 20);").status.code(), Some(255));
    let o = run(&d, &["--memory=200"], "ini_set('memory_limit', -1); $a = []; while (true) $a[] = str_repeat('x', 1 << 20);");
    assert!(!o.status.success());
}

#[test]
fn php_still_works() {
    let d = Dir::new();
    let r = out(&d, &[], "try { throw new Exception('e'); } catch (Exception $e) { echo $e->getMessage(); }
        echo PHP_INT_MAX, ' ', mb_strtoupper('ώ'), preg_replace('/b+/', 'x', 'abbc'), json_encode(1.5), ' ';
        try { (new Fiber(fn() => 1))->start(); } catch (Error $e) { echo $e->getMessage(); }");
    assert_eq!(r, "e9223372036854775807 Ώaxc1.5 Fibers are not supported by this phox build");
    let o = run(&d, &[], "register_shutdown_function(fn() => print('bye')); nope();");
    assert!(String::from_utf8_lossy(&o.stdout).ends_with("bye") && o.status.code() == Some(255));
}

#[test]
fn requests_share_nothing() {
    let d = Dir::new();
    let s = Server::new(&d, &["--allow-tmp", "--timeout=1"], r#"
        class C { static $n = 0; }
        switch ($_SERVER['PATH_INFO'] ?? strtok($_SERVER['REQUEST_URI'], '?')) {
            case '/n': echo ++C::$n, ini_get('precision'), count(scandir('/tmp')), var_export(getenv('HTTP_PROXY'), true); ini_set('precision', 3); touch('/tmp/x'); putenv('HTTP_PROXY=x'); break;
            case '/r': echo json_encode([random_int(0, PHP_INT_MAX), mt_rand(), mt_rand(), uniqid('', true), session_create_id(), bin2hex((new Random\Randomizer)->getBytes(8))]); break;
            case '/hits': echo opcache_get_status()['opcache_statistics']['hits']; break;
            case '/stack': $a = []; for ($i = 0; $i < 200000; $i++) $a = [$a]; serialize($a);
            case '/loop': while (true);
        }"#);
    let body = |p: &str| s.get(p).split_once("\r\n\r\n").unwrap().1.to_owned();
    for _ in 0..5 {
        assert_eq!(body("/n"), "1142false");
    }
    let random: Vec<Vec<String>> = (0..20)
        .map(|_| body("/r").trim_matches(['[', ']']).split(',').map(str::to_owned).collect())
        .collect();
    for column in 0..6 {
        let unique: std::collections::HashSet<_> = random.iter().map(|r| &r[column]).collect();
        assert_eq!(unique.len(), random.len(), "column {column} repeats: {random:?}");
    }
    assert_ne!(body("/hits"), "0", "the snapshot has no warm opcache");
    // One request dies, the others do not notice.
    assert!(s.get("/stack").starts_with("HTTP/1.1 500"));
    assert!(s.get("/loop").starts_with("HTTP/1.1 504"));
    assert_eq!(body("/n"), "1142false");
}

#[test]
fn log_lines_cannot_be_forged() {
    let d = Dir::new();
    let r = out(&d, &["--ini=log_errors=1"], r#"error_log("a\n[php] fake \e[31m");"#);
    assert_eq!(r, "[php] a\\n[php] fake \\u{1b}[31m\n");
}
