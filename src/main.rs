mod changes;
mod database;
mod fastcgi;
mod http;
mod mysql;
mod net;
mod parts;
mod policy;
mod rules;
mod sandbox;
mod tls;
mod web;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use wasmtime::{Result, bail, error::Context};

use policy::Grants;
use sandbox::{Mode, Request, Sandbox, TimedOut};

/// PHP in a box: a script can only touch what you grant it.
#[derive(Parser)]
struct Cli {
    /// The directory with the parts of the box: PHP, curl and the C library.
    #[arg(long = "box", env = "PHOX_BOX", value_name = "DIR", global = true, default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/.build/box"))]
    parts: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run one script and print its output.
    Run {
        #[command(flatten)]
        grants: Grants,
        script: PathBuf,
    },
    /// Serve a site over HTTP, or to a web server.
    Serve {
        #[command(flatten)]
        site: Site,
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: std::net::SocketAddr,
        /// Speak FastCGI instead of HTTP, to a web server such as Caddy or nginx. Whoever can connect
        /// can start every PHP file in the document root, and say who the visitor is.
        #[arg(long)]
        fastcgi: bool,
        /// Changed PHP files are noticed at once, but compiled for each request. Once they stay
        /// the same for this long, take a new snapshot that has them. 0 turns that off.
        #[arg(long, value_name = "SECONDS", default_value_t = 60)]
        refresh_after: u64,
    },
    /// Time requests without HTTP in the way.
    Bench {
        #[command(flatten)]
        site: Site,
        #[arg(short = 'n', long, default_value_t = 200)]
        requests: usize,
        #[arg(short, long, default_value_t = 1)]
        concurrency: usize,
        /// Print the body of the first response.
        #[arg(long)]
        show: bool,
        url: String,
    },
}

#[derive(Args)]
struct Site {
    #[command(flatten)]
    grants: Grants,
    /// The project. PHP may read all of it, and write nothing.
    #[arg(long)]
    app: PathBuf,
    /// The document root, inside the project.
    #[arg(long, default_value = "public")]
    docroot: PathBuf,
    /// Requests to run before the snapshot is taken, so that opcache is warm.
    #[arg(long, value_name = "URL")]
    warmup: Vec<String>,
    #[arg(long, value_enum, default_value = "clone")]
    mode: Mode,
}

/// Defaults first, so that --ini can override them.
fn ini(grants: &Grants, extra: &str) -> String {
    let mut ini = format!(
        "display_errors=0\nlog_errors=1\nhtml_errors=0\nmemory_limit=128M\nmax_execution_time=0\n\
         variables_order=GPCS\nrequest_order=GP\nshort_open_tag=0\noutput_buffering=4096\n\
         opcache.enable=1\nopcache.memory_consumption=64\nopcache.interned_strings_buffer=8\n\
         opcache.max_accelerated_files=20000\n\
         opcache.validate_timestamps=0\nopcache.file_update_protection=0\n\
         sys_temp_dir=/tmp\nrealpath_cache_size=4M\nrealpath_cache_ttl=86400\n{extra}\n"
    );
    for line in &grants.ini {
        ini.push_str(line);
        ini.push('\n');
    }
    ini
}

impl Site {
    async fn open(mut self) -> Result<web::Site> {
        let app = policy::canonical_dir(&self.app)?;
        let docroot = policy::canonical_dir(&app.join(&self.docroot))?;
        if !docroot.starts_with(&app) {
            bail!("the document root is outside the project");
        }
        self.grants.allow_read.push(app);
        let warmup: Vec<Request> = self.warmup.iter().map(|u| web::get(&docroot, u)).collect::<Result<_>>()?;
        let ini = ini(&self.grants, "");
        let (sandbox, times) = Sandbox::new(&cli_parts(), self.grants.clone(), ini, warmup, self.mode, None).await?;
        eprintln!(
            "phox: ready ({:?}, snapshot {:.2?}, compile {:.2?})",
            self.mode, times.snapshot, times.compile
        );
        Ok(web::Site { sandbox: Arc::new(sandbox), docroot, timeout: self.grants.timeout(), mode: self.mode, shared: Default::default() })
    }
}

fn cli_parts() -> PathBuf {
    Cli::parse().parts
}

fn main() -> ExitCode {
    // By default every thread gets a heap of its own, and the compiler's threads leave holes in
    // theirs. This halves the memory that phox takes, if it comes before the first thread.
    // SAFETY: no preconditions.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, 4) };
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("phox: {e:?}");
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn run() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Run { mut grants, script } => {
            let script = script.canonicalize().with_context(|| format!("cannot open {}", script.display()))?;
            grants.allow_read.push(script.parent().unwrap().to_owned());
            let ini = ini(&grants, "display_errors=1\nlog_errors=0\nopcache.enable=0\nimplicit_flush=1");
            let parts = cli_parts();
            let cache = parts.with_file_name("cache");
            let (sandbox, _) = Sandbox::new(&parts, grants.clone(), ini, vec![], Mode::Clone, Some(&cache)).await?;
            let request = web::request("GET", "/", "", &script, "/".as_ref()); // PHP_SELF is the full path
            let result = sandbox.instance().await?.handle(&request, grants.timeout()).await;
            sandbox.close().await;
            match result {
                Ok(response) => {
                    std::io::stdout().write_all(&response.body)?;
                    Ok(ExitCode::from(response.exit_status))
                }
                Err(e) if e.is::<TimedOut>() => {
                    eprintln!("phox: {TimedOut}");
                    Ok(ExitCode::from(124))
                }
                // Old versions of PHP end at once when they are out of memory, and say so themselves.
                Err(e) => match e.downcast_ref::<wasmtime_wasi::I32Exit>() {
                    Some(exit) => Ok(ExitCode::from(exit.0 as u8)),
                    None => Err(e),
                },
            }
        }
        Command::Serve { site, listen, fastcgi, refresh_after } => {
            let site = Arc::new(site.open().await?);
            if refresh_after > 0 {
                tokio::spawn(site.sandbox.clone().refresh(Duration::from_secs(refresh_after)));
            }
            web::serve(site, listen, fastcgi).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Bench { site, requests, concurrency, show, url } => {
            let site = Arc::new(site.open().await?);
            let request = web::get(&site.docroot, &url)?;
            bench(site, request, requests, concurrency, show).await?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn bench(site: Arc<web::Site>, request: Request, n: usize, concurrency: usize, show: bool) -> Result<()> {
    let first = site.respond(&request).await?;
    println!("status {}, {} bytes", first.status, first.body.len());
    if show {
        println!("{}", String::from_utf8_lossy(&first.body));
    }
    for _ in 0..20 {
        site.respond(&request).await?;
    }
    let request = Arc::new(request);
    let start = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..concurrency {
        let (site, request) = (site.clone(), request.clone());
        tasks.push(tokio::spawn(async move {
            let mut times: Vec<Duration> = Vec::new();
            for _ in 0..n / concurrency {
                let t = Instant::now();
                site.respond(&request).await?;
                times.push(t.elapsed());
            }
            Ok::<_, wasmtime::Error>(times)
        }));
    }
    let mut times = Vec::new();
    for t in tasks {
        times.extend(t.await??);
    }
    let total = start.elapsed();
    times.sort();
    let at = |q: f64| times[((times.len() - 1) as f64 * q) as usize].as_secs_f64() * 1e3;
    println!(
        "{} requests, {concurrency} at a time: p50 {:.2} ms, p99 {:.2} ms, {:.0} req/s",
        times.len(), at(0.5), at(0.99), times.len() as f64 / total.as_secs_f64()
    );
    Ok(())
}
