//! Changed PHP files, without a restart.

use std::time::{Duration, Instant};

mod common;
use common::{Dir, Server};

/// Says what part.php returns, and whether the snapshot had it compiled as it is now.
const INDEX: &str = "$part = __DIR__ . '/part.php'; $kept = opcache_is_script_cached($part);
    if (isset($_GET['write'])) file_put_contents($part, $_GET['write']);
    echo include $part, $kept ? ' kept' : ' compiled';";

fn part(d: &Dir, php: &str) {
    std::fs::write(d.path("app/public/part.php"), format!("<?php {php}")).unwrap();
}

fn wait_for(s: &Server, what: impl Fn() -> bool) {
    let start = Instant::now();
    while !what() {
        assert!(start.elapsed() < Duration::from_secs(30), "it did not happen. Last: {:?}, log: {}", s.body("/"), s.log());
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn changed_files_run_at_once() {
    let d = Dir::new();
    part(&d, "return 1;");
    let s = Server::new(&d, &["--allow-write", &d.path("app/public"), "--refresh-after=0"], INDEX);
    assert_eq!(s.body("/"), "1 kept");

    // As a deploy does it, with a file of the same size and age.
    let file = d.path("app/public/part.php");
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    part(&d, "return 2;");
    std::fs::File::open(&file).unwrap().set_modified(mtime).unwrap();
    assert_eq!(s.body("/"), "2 compiled");

    // As a plugin does it.
    s.body("/?write=%3C?php%20return%203;");
    assert_eq!(s.body("/"), "3 compiled");

    std::fs::remove_file(&file).unwrap();
    assert_eq!(s.body("/"), " compiled");
    part(&d, "return 4;");
    assert_eq!(s.body("/"), "4 compiled");
}

#[test]
fn a_new_snapshot_has_the_changes() {
    let d = Dir::new();
    part(&d, "return 1;");
    let s = Server::new(&d, &["--refresh-after=1"], INDEX);
    assert_eq!(s.body("/"), "1 kept");
    part(&d, "return 2;");
    assert_eq!(s.body("/"), "2 compiled");
    wait_for(&s, || s.body("/") == "2 kept");
}

#[test]
fn a_warmup_that_fails_does_no_harm() {
    let d = Dir::new();
    part(&d, "return 1;");
    let s = Server::new(&d, &["--refresh-after=1", "--allow-env=TOKEN"], INDEX);
    // Only requests see the variable, a warm-up does not.
    part(&d, "if (!getenv('TOKEN')) throw new Exception('no token'); return getenv('TOKEN');");
    wait_for(&s, || s.log().contains("the old snapshot stays"));
    assert!(s.log().contains("warm-up request / failed with status 500"), "{}", s.log());
    assert_eq!(s.body("/"), "t0k3n compiled");
}

#[test]
fn files_that_the_warmup_writes_are_in_the_snapshot() {
    let d = Dir::new();
    let s = Server::new(&d, &["--allow-write", &d.path("app/public"), "--refresh-after=0"], &format!(
        "if (!is_file(__DIR__ . '/part.php')) file_put_contents(__DIR__ . '/part.php', '<?php return 1;'); {INDEX}"
    ));
    assert_eq!(s.body("/"), "1 kept");
}
