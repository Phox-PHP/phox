//! Attack the box from the inside, through the real binary. Needs a box, see box.sh.

use std::io::Write;
use std::net::TcpListener;
use std::time::{Duration, Instant};

mod common;
use common::{Dir, Server, out, run};

#[test]
fn files_outside_the_grants_do_not_exist() {
    let d = Dir::new();
    std::os::unix::fs::symlink(d.path("secret.txt"), d.path("app/link")).unwrap();
    let secret = d.path("secret.txt");
    let r = out(&d, &[], &format!(
        "foreach (array('{secret}', __DIR__.'/../secret.txt', __DIR__.'/link', '/etc/passwd', '/proc/self/environ',
            'php://filter/read=string.rot13/resource={secret}', 'file://{secret}') as $f) echo var_export(@file_get_contents($f), true), ' ';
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
    // The script's own directory can be read anyway. That must not undo a grant around it.
    assert_eq!(out(&d, &["--allow-write", &d.path("")], "echo file_put_contents(__DIR__.'/c', 'x');"), "1");
}

#[test]
fn no_processes() {
    let d = Dir::new();
    let r = out(&d, &[], "foreach (array('shell_exec', 'exec', 'system', 'passthru') as $f) echo @$f('id') ?: '-'; echo @popen('id', 'r') ? 'yes' : '-', function_exists('proc_open') ? 'yes' : '-', extension_loaded('ffi') ? 'yes' : '-';");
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
    assert_eq!(out(&d, &["--allow-net=127.0.0.1"], "echo @stream_socket_server('tcp://127.0.0.1:0') ? 'listening' : 'no', @stream_socket_client('udp://127.0.0.1:53') ? 'udp' : 'no';"), "nono");
}

#[test]
fn a_warmup_that_tried_the_network_does_no_harm() {
    let d = Dir::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let s = Server::new(&d, &["--allow-net=localhost"], &format!(
        "file_put_contents('php://stderr', 'x'); echo @fsockopen('localhost', {port}) ? 'connected' : 'no';"
    ));
    assert_eq!(s.body("/"), "connected");
}

#[test]
fn the_environment_is_private() {
    let d = Dir::new();
    // Before 7.1, getenv() does not give all of them.
    let (ini, all) = ("--ini=variables_order=EGPCS", "$all = PHP_VERSION_ID < 70100 ? $_ENV : getenv();");
    assert_eq!(out(&d, &[ini], &format!("{all} echo json_encode(array($all, $_ENV, getenv('TOKEN')));")), "[[],[],false]");
    assert_eq!(out(&d, &[ini, "--allow-env=TOKEN"], &format!("{all} echo json_encode($all);")), r#"{"TOKEN":"t0k3n"}"#);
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
    // Security fixes for old versions make them end at once. There are none for 5.3.
    let version: u32 = out(&d, &[], "echo PHP_VERSION_ID;").parse().unwrap();
    let old = (50600..80200).contains(&version);
    assert_eq!(run(&d, &[], "$a = array(); while (true) $a[] = str_repeat('x', 1 << 20);").status.code(), Some(if old { 1 } else { 255 }));
    let o = run(&d, &["--memory=200"], "ini_set('memory_limit', -1); $a = array(); while (true) $a[] = str_repeat('x', 1 << 20);");
    assert!(!o.status.success());
}

#[test]
fn php_still_works() {
    let d = Dir::new();
    let r = out(&d, &[], "try { throw new Exception('e'); } catch (Exception $e) { echo $e->getMessage(); }
        if (PHP_VERSION_ID < 50600) mb_internal_encoding('UTF-8'); // the default since
        echo PHP_INT_MAX, ' ', mb_strtoupper('ώ'), preg_replace('/b+/', 'x', 'abbc'), json_encode(1.5), ' ';
        if (PHP_VERSION_ID < 80100) die('no fibers');
        try { $f = new Fiber('time'); $f->start(); } catch (Error $e) { echo $e->getMessage(); }");
    let fibers = r.strip_prefix("e9223372036854775807 Ώaxc1.5 ").unwrap_or_else(|| panic!("{r}"));
    assert!(["no fibers", "Fibers are not supported by this phox build"].contains(&fibers));
    let o = run(&d, &[], "register_shutdown_function(function () { print('bye'); }); nope();");
    assert!(String::from_utf8_lossy(&o.stdout).ends_with("bye") && o.status.code() == Some(255));
}

/// Addresses have 32 bits in a box, and PHP asks in many places how wide its integers may be.
#[test]
fn integers_have_64_bits() {
    let d = Dir::new();
    let r = out(&d, &["--ini=date.timezone=UTC"], "$big = 5000000000;
        echo json_encode(array($big * 2, -$big, abs(-$big), $big * $big === 2.5e19, $big % 3000000000, 1 << 40, (int) '5000000000', (int) 5e9,
            array_sum(array($big, 1)), max(1, $big), hexdec('1ffffffff'), -PHP_INT_MAX - 1 === ~PHP_INT_MAX, is_float(PHP_INT_MAX + 1),
            strtotime('2100-01-01 UTC'), gmdate('Y B', 4102448400), sprintf('%d %x', $big, $big),
            number_format(15151, -2) === number_format(15151.0, -2), ini_set('memory_limit', '4G') !== false, strlen(str_repeat('x', 5000000))));");
    assert_eq!(r, "[10000000000,-5000000000,5000000000,true,2000000000,1099511627776,5000000000,5000000000,\
        5000000001,5000000000,8589934591,true,true,4102444800,\"2100 083\",\"5000000000 12a05f200\",true,true,5000000]");
}

#[test]
fn requests_share_nothing() {
    let d = Dir::new();
    let s = Server::new(&d, &["--allow-tmp", "--timeout=1"], r#"
        class C { static $n = 0; }
        function session() { // with an id that PHP made up
            if (function_exists('session_create_id')) return session_create_id();
            session_start();
            return session_id();
        }
        function bytes() {
            if (PHP_VERSION_ID >= 80200) { $r = new Random\Randomizer; return bin2hex($r->getBytes(8)); }
            return function_exists('random_bytes') ? bin2hex(random_bytes(8)) : str_shuffle('0123456789abcdefghijklmnopqrstuvwxyz');
        }
        switch (isset($_SERVER['PATH_INFO']) ? $_SERVER['PATH_INFO'] : strtok($_SERVER['REQUEST_URI'], '?')) {
            case '/n': echo ++C::$n, ini_get('precision'), count(scandir('/tmp')), var_export(getenv('HTTP_PROXY'), true); ini_set('precision', 3); touch('/tmp/x'); putenv('HTTP_PROXY=x'); break;
            case '/r': echo json_encode(array(function_exists('random_int') ? random_int(0, PHP_INT_MAX) : rand(), mt_rand(), mt_rand(),
                lcg_value(), uniqid('', true), session(), bytes())); break;
            case '/hits': $s = opcache_get_status(); echo $s['opcache_statistics']['hits']; break;
            case '/stack': $a = array(); for ($i = 0; $i < 200000; $i++) $a = array($a); serialize($a);
            case '/loop': while (true);
        }"#);
    for _ in 0..5 {
        assert_eq!(s.body("/n"), "1142false");
    }
    let random: Vec<Vec<String>> = (0..20)
        .map(|_| s.body("/r").trim_matches(['[', ']']).split(',').map(str::to_owned).collect())
        .collect();
    for column in 0..7 {
        let unique: std::collections::HashSet<_> = random.iter().map(|r| &r[column]).collect();
        assert_eq!(unique.len(), random.len(), "column {column} repeats: {random:?}");
    }
    assert_ne!(s.body("/hits"), "0", "the snapshot has no warm opcache");
    // One request dies, the others do not notice.
    assert!(s.get("/stack").starts_with("HTTP/1.1 500"));
    assert!(s.get("/loop").starts_with("HTTP/1.1 504"));
    assert_eq!(s.body("/n"), "1142false");
}

#[test]
fn log_lines_cannot_be_forged() {
    let d = Dir::new();
    let r = out(&d, &["--ini=log_errors=1"], r#"error_log("a\n[php] fake \x1b[31m");"#);
    assert_eq!(r, "[php] a\\n[php] fake \\u{1b}[31m\n");
}
