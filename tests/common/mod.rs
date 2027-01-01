//! Runs PHP through the real binary. All PHP in these tests is written for 5.3, so that the same tests
//! run with every version.
#![allow(dead_code)] // each test program uses a part of it

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub struct Dir(pub PathBuf);
impl Dir {
    pub fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("phox-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(dir.join("app/public")).unwrap();
        std::fs::write(dir.join("secret.txt"), "TOP SECRET").unwrap();
        Self(dir.canonicalize().unwrap())
    }
    pub fn path(&self, p: &str) -> String {
        self.0.join(p).to_str().unwrap().to_owned()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The file holds the authorities to trust, if the test makes one. cargo sets the directory.
fn phox(dir: &Dir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_phox"));
    command.env("TOKEN", "t0k3n").env("SSL_CERT_FILE", dir.path("authorities.pem")).env_remove("SSL_CERT_DIR");
    command
}

pub fn run(dir: &Dir, args: &[&str], php: &str) -> Output {
    let script = dir.path("app/test.php");
    std::fs::write(&script, format!("<?php {php}")).unwrap();
    phox(dir).arg("run").args(args).arg(script).output().unwrap()
}
pub fn out(dir: &Dir, args: &[&str], php: &str) -> String {
    let o = run(dir, args, php);
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// Whether this version of PHP has a constant.
pub fn defined(constant: &str) -> bool {
    match out(&Dir::new(), &[], &format!("echo json_encode(defined('{constant}'));")).as_str() {
        "true" => true,
        "false" => false,
        other => panic!("{other}"),
    }
}

/// A site of one PHP file, warmed up with its front page.
pub struct Server(Child, String, Arc<Mutex<String>>);
impl Server {
    pub fn new(dir: &Dir, args: &[&str], php: &str) -> Self {
        std::fs::write(dir.path("app/public/index.php"), format!("<?php {php}")).unwrap();
        let mut child = phox(dir)
            .args(["serve", "--listen", "127.0.0.1:0", "--warmup", "/", "--warmup", "/", "--app", &dir.path("app")])
            .args(args)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let addr = loop {
            let line = lines.next().expect("phox did not start").unwrap();
            eprintln!("{line}"); // shown if the test fails
            if let Some((_, addr)) = line.split_once("listening on ").and_then(|(_, url)| url.split_once("://")) {
                break addr.to_owned();
            }
        };
        let log = Arc::new(Mutex::new(String::new()));
        let writer = log.clone();
        std::thread::spawn(move || lines.for_each(|line| *writer.lock().unwrap() += &(line.unwrap() + "\n")));
        Self(child, addr, log)
    }
    pub fn connect(&self) -> TcpStream {
        TcpStream::connect(&self.1).unwrap()
    }
    pub fn get(&self, path: &str) -> String {
        let mut s = self.connect();
        write!(s, "GET {path} HTTP/1.1\r\nhost: x\r\nproxy: evil\r\nconnection: close\r\n\r\n").unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        r
    }
    /// What phox has logged since it started.
    pub fn log(&self) -> String {
        self.2.lock().unwrap().clone()
    }
    pub fn body(&self, path: &str) -> String {
        self.get(path).split_once("\r\n\r\n").unwrap().1.to_owned()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
