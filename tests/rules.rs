//! The operator's rules, in JavaScript.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

mod common;
use common::{Dir, Server, defined, out};

/// A web server that sends back the head of each request.
fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            std::thread::spawn(move || {
                let mut s = BufReader::new(s.unwrap());
                loop {
                    let mut head = String::new();
                    while s.read_line(&mut head).unwrap() > 2 {}
                    if head.is_empty() {
                        return;
                    }
                    write!(s.get_mut(), "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{head}", head.len()).unwrap();
                }
            });
        }
    });
    port
}

const GET: &str = "
    function get($url, $options = array()) {
        $c = curl_init($url);
        if (defined('CURLOPT_PATH_AS_IS')) $options[CURLOPT_PATH_AS_IS] = true;
        curl_setopt_array($c, $options + array(CURLOPT_RETURNTRANSFER => true));
        $r = curl_exec($c);
        return $r === false ? 'error ' . curl_errno($c) . ': ' . curl_error($c) : strtok($r, \"\\r\");
    }
";

/// What PHP prints with these rules, and what phox adds to it.
fn with(d: &Dir, grants: &[&str], rules: &str, php: &str) -> String {
    std::fs::write(d.path("rules.js"), rules).unwrap();
    let rules = format!("--rules={}", d.path("rules.js"));
    out(d, &[&[rules.as_str()], grants].concat(), &format!("{GET}{php}"))
}

#[test]
fn rules_decide_about_each_request() {
    let (d, port) = (Dir::new(), echo());
    let grant = format!("--allow-net=http://localhost:{port}");
    let rules = "
        phox.addRule((action) => {
            if (action.id === 'net.connect') return phox.Result.YES;
        });
        phox.addRule((action, subject) => {
            if (action.path.startsWith('/forbidden/')) return phox.Result.NO;
            if (action.method === 'POST') return action.headers['x-key'] === 'a, b' ? phox.Result.YES : null;
            if (action.query === 'q=%C3%A4' && action.url.endsWith('/search?q=%C3%A4')) return phox.Result.YES;
            if (/^\\/v[12]\\//.test(action.path)) return phox.Result.YES;
        });";
    let get = |target: &str, options: &str| {
        let php = format!("echo get('http://localhost:{port}{target}', array({options}));");
        with(&d, &[&grant], rules, &php)
    };
    assert_eq!(get("/v1/a", ""), "GET /v1/a HTTP/1.1");
    assert_eq!(get("/search?q=ä", ""), "GET /search?q=ä HTTP/1.1");
    assert_eq!(get("/a", "CURLOPT_POSTFIELDS => '', CURLOPT_HTTPHEADER => array('X-Key: a', 'x-key: b')"), "POST /a HTTP/1.1");
    let refused = get("/v3/a", "");
    assert!(refused.contains(&format!("phox: refused: GET http://localhost:{port}/v3/a: no rule allows it\n")), "{refused}");
    assert!(get("/a", "CURLOPT_POSTFIELDS => ''").contains("no rule allows it"));
    assert!(get("/forbidden/a", "").contains("a rule forbids it"));

    // These could be anything for the server, so rules cannot say something useful about them.
    let has_path_as_is = defined("CURLOPT_PATH_AS_IS");
    for path in ["/v1/../forbidden/a", "/v1/%2e%2E/forbidden/a", "/v1/..%2fforbidden/a", "/v1/..;/forbidden/a"] {
        // Old versions of PHP cannot tell curl to leave such a path alone.
        assert!(!has_path_as_is || get(path, "").contains("the path has . or .. in it"), "{path}");
        let php = format!("$s = fsockopen('localhost', {port}); fwrite($s, \"GET {path} HTTP/1.1\\r\\nHost: localhost:{port}\\r\\n\\r\\n\");");
        assert!(with(&d, &[&grant], rules, &php).contains("the path has . or .. in it"), "{path}");
    }

    // One connection, several requests: each is asked about.
    let php = format!("
        $c = curl_init();
        foreach (array('/v1/a', '/v2/b', '/v3/c', '/v1/d') as $path) {{
            curl_setopt_array($c, array(CURLOPT_URL => \"http://localhost:{port}$path\", CURLOPT_RETURNTRANSFER => true));
            echo curl_exec($c) === false ? 'no' : 'yes', ' ';
        }}");
    assert!(with(&d, &[&grant], rules, &php).starts_with("yes yes no yes "));
}

#[test]
fn rules_decide_about_connections() {
    let (d, port) = (Dir::new(), echo());
    let rules = format!("phox.addRule((a) => a.id === 'net.connect' && a.port === {port} && a.host === 'localhost' ? 'yes' : 'no')");
    let php = format!("echo get('http://localhost:{port}/'), '|', get('http://localhost:1/'), '|', get('http://nowhere.invalid/');");
    let text = with(&d, &["--allow-net=localhost", "--allow-net=http://nowhere.invalid"], &rules, &php);
    assert!(text.starts_with("GET / HTTP/1.1|error 7: "), "{text}");
    assert!(text.contains("phox: refused: connection to localhost:1: a rule forbids it"), "{text}");
    assert!(text.contains("phox: refused: connection to nowhere.invalid:80: a rule forbids it"), "{text}");

    let text = with(&d, &["--allow-net=localhost"], include_str!("../examples/rules.js"), &php);
    assert!(text.contains(r#"phox: rules: a visitor's request wanted localhost for "#), "{text}");

    // They cannot give more than what is granted.
    let php = format!("echo get('http://127.0.0.1:{port}/');");
    let text = with(&d, &["--allow-net=example.com"], "phox.addRule(() => 'yes')", &php);
    assert!(text.starts_with("error 7: "), "{text}");
}

#[test]
fn rules_that_fail_allow_nothing() {
    let (d, port) = (Dir::new(), echo());
    let ask = |rules: &str| with(&d, &["--allow-net=localhost"], rules, &format!("echo get('http://localhost:{port}/');"));
    for (rule, why) in [
        ("() => true", "a rule returned true, which is neither phox.Result.YES nor NO"),
        ("async () => 'yes'", "a rule returned {}, which is neither"),
        ("() => {}", "no rule allows it"),
        ("(a) => a.no.such", "TypeError: "),
        ("() => { throw 'up\\n\\x1b[31m' }", "a rule failed: a rule threw \"up\\n"),
        ("() => { while (true); }", "a rule took too long"),
        ("() => /^(a+)+$/.test('a'.repeat(50) + '!')", "a rule took too long"),
        ("() => { for (let a = ['x'];;) a.push(...a); }", "phox: refused: connection to localhost"),
        ("function f() { return f() + 1; }", "recursi"),
    ] {
        let text = ask(&format!("phox.addRule({rule})"));
        assert!(text.starts_with("error 7: ") && text.contains(why), "{rule}: {text}");
    }
    for (rules, why) in [
        ("phox.addRule(", "SyntaxError"),
        ("phox.addRule('yes')", "phox.addRule() takes a function"),
        ("// later", "there are no rules in "),
        ("while (true);", "cannot use the rules in "),
    ] {
        let text = ask(rules);
        assert!(text.contains(why) && !text.contains("error 7") && !text.contains("GET /"), "{rules}: {text}");
    }
    assert!(ask("phox.addRule(() => { phox.log('hi', { a: 1 }, null, 'x\\ny'); return 'yes'; })").contains("phox: rules: hi {\"a\":1} null x"));
}

#[test]
fn each_decision_starts_afresh() {
    let (d, port) = (Dir::new(), echo());
    let rules = "
        let asked = 0;
        const loaded = Date.now();
        phox.addRule((action) => {
            phox.log('random', Math.random());
            if (Date.now() <= loaded) throw new Error('time stands still');
            Object.prototype.seen = (Object.prototype.seen ?? 0) + 1;
            return ++asked === 1 && Object.prototype.seen === 1 ? 'yes' : 'no';
        });";
    let php = format!("for ($i = 0; $i < 3; $i++) echo get('http://localhost:{port}/'), '|';");
    let text = with(&d, &[&format!("--allow-net=http://localhost:{port}")], rules, &php);
    assert!(text.starts_with(&"GET / HTTP/1.1|".repeat(3)), "{text}");
    let mut numbers: Vec<_> = text.lines().filter(|l| l.contains("random")).collect();
    let all = numbers.len();
    numbers.sort();
    numbers.dedup();
    assert!(all == 4 && numbers.len() == all, "{text}");
}

#[test]
fn rules_know_what_php_was_asked_for() {
    let (d, port) = (Dir::new(), echo());
    std::fs::write(d.path("rules.js"), "
        phox.addRule((action, subject) => {
            phox.log(subject);
            if (subject.uri === '/good?x=1' && subject.method === 'GET' && subject.address === '127.0.0.1') return 'yes';
        });").unwrap();
    let args = [format!("--allow-net=http://localhost:{port}"), format!("--rules={}", d.path("rules.js"))];
    let php = format!("{GET} echo get('http://localhost:{port}/');");
    let server = Server::new(&d, &[&args[0], &args[1]], &php);
    for _ in 0..3 {
        assert_eq!(server.body("/good?x=1"), "GET / HTTP/1.1", "{}", server.log());
        assert!(server.body("/bad?x=1").starts_with("error 7: "));
    }
    assert!(server.log().contains("/app/public/index.php\""), "{}", server.log());
}
