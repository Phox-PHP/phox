//! The engine, the snapshot, and the instances that requests run in.

use std::hash::{Hash, Hasher};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{
    Config, Enabled, Engine, InstanceAllocationStrategy, Module, PoolingAllocationConfig, Ref, Result, Store,
    StoreLimits, StoreLimitsBuilder, UpdateDeadline, bail, error::Context,
};
use wasmtime_wasi::p2::bindings::sockets::{ip_name_lookup, tcp};
use wasmtime_wasi::sockets::WasiSocketsCtxView;
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wizer::Wizer;

use crate::changes::{Patience, Scripts};
use crate::database::Databases;
use crate::net::{Activity, HasNet, Net};
use crate::parts;
use crate::policy::{Grants, NetPolicy, printable};
use crate::rules::Rules;
use crate::tls::{self, Clients};

mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "php",
        imports: { "phox:php/database": async | trappable },
        exports: { default: async },
        with: { "phox:php/database.connection": crate::database::Connection },
    });
}
pub use bindings::phox::php::database as db;
pub use bindings::phox::php::types::{Field, Request, Response};
use bindings::{Php, PhpPre};

/// How often a running instance looks at the clock.
const TICK: Duration = Duration::from_millis(5);

/// Everything the host knows about one instance.
pub struct State {
    wasi: WasiCtx,
    pub table: ResourceTable,
    pub databases: Arc<Databases>,
    /// How many connections to databases this instance has open.
    pub connections: u32,
    limits: StoreLimits,
    net: Arc<NetPolicy>,
    clients: Arc<Clients>,
    activity: Activity,
    ini: String,
    /// The operator's limit, then PHP's own, which can only be sooner.
    deadline: Instant,
    php_deadline: Option<Instant>,
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView { ctx: &mut self.wasi, table: &mut self.table }
    }
}

impl bindings::phox::php::types::Host for State {}

impl bindings::phox::php::host::Host for State {
    fn ini(&mut self) -> String {
        self.ini.clone()
    }
    fn log(&mut self, message: Vec<u8>) {
        eprintln!("[php] {}", printable(&String::from_utf8_lossy(&message)));
    }
    fn set_timeout(&mut self, seconds: u32) {
        self.php_deadline = (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds.into()));
    }
}

#[derive(Debug)]
pub struct TimedOut;
impl std::fmt::Display for TimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("time limit reached")
    }
}
impl std::error::Error for TimedOut {}

/// Where a request's instance comes from.
#[derive(Clone, Copy, Debug, PartialEq, clap::ValueEnum)]
pub enum Mode {
    /// A clone of the warm snapshot for each request. The point of all this.
    Clone,
    /// Start PHP from nothing for each request, as CGI does.
    Cold,
    /// One instance for all requests, as PHP-FPM's workers are. Does not notice changed files.
    Reuse,
}

pub struct Sandbox {
    engine: Engine,
    linker: Linker<State>,
    /// The parts of the box, joined.
    bytes: Vec<u8>,
    warmup: Vec<Request>,
    mode: Mode,
    /// Run by a person in a terminal, who wants to see what PHP writes to php://stderr.
    interactive: bool,
    grants: Grants,
    ini: String,
    databases: Arc<Databases>,
    clients: Arc<Clients>,
    rules: Option<Arc<Rules>>,
    /// Requests start from this. None only until `new` is done.
    current: RwLock<Option<Arc<Start>>>,
}

/// What requests start from.
struct Start {
    pre: PhpPre<State>,
    scripts: Scripts,
}

#[derive(Default)]
pub struct BuildTimes {
    pub snapshot: Duration,
    pub compile: Duration,
}

pub struct Instance {
    store: Store<State>,
    php: Php,
    /// The files that are not what the snapshot has.
    changed: Vec<String>,
    _tmp: Option<TempDir>,
}

/// A directory that goes away with its instance.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!("phox-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().join(name);
        // Fails if it exists, so nobody else can have prepared it for us.
        std::fs::DirBuilder::new().mode(0o700).create(&dir).context("cannot make a temporary directory")?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Start an engine, with the fast way to clean up between requests if it can be trusted.
///
/// Wasmtime can ask Linux which pages an instance wrote (PAGEMAP_SCAN) and restore only
/// those. Since Linux 7.3 the answer is always "none", and Wasmtime 52 believes it: the next
/// instance then starts with the memory of the last one. That is the worst thing that can
/// happen here, so phox does not go by versions. It looks.
/// https://github.com/bytecodealliance/wasmtime/issues/15395
///
/// Without `recycle`, nothing runs after the first request, and there is nothing to check.
pub fn engine(grants: &Grants, recycle: bool) -> Result<Engine> {
    let mut engine = None;
    if recycle && PoolingAllocationConfig::is_pagemap_scan_available() {
        let fast = new_engine(grants, Enabled::Yes)?;
        if recycles_cleanly(&fast)? {
            engine = Some(fast);
        } else {
            eprintln!("phox: dirty-page tracking does not work on this kernel, using the slower reset");
        }
    }
    let engine = match engine {
        Some(engine) => engine,
        None => {
            let slow = new_engine(grants, Enabled::No)?;
            if recycle && !recycles_cleanly(&slow)? {
                bail!("memory survives from one instance to the next, refusing to run");
            }
            slow
        }
    };

    let ticker = engine.weak();
    std::thread::spawn(move || {
        while let Some(engine) = ticker.upgrade() {
            engine.increment_epoch();
            drop(engine);
            std::thread::sleep(TICK);
        }
    });
    Ok(engine)
}

fn new_engine(grants: &Grants, pagemap_scan: Enabled) -> Result<Engine> {
    let mut pool = PoolingAllocationConfig::default();
    pool.total_component_instances(256)
        .total_core_instances(1024)
        .total_memories(256)
        .total_tables(1024)
        .total_stacks(256)
        .max_component_instance_size(4 << 20)
        .max_core_instance_size(4 << 20)
        .max_memory_size(grants.memory << 20)
        .table_elements(100_000)
        // Up to this much is copied back instead of dropped and faulted in again.
        .pagemap_scan(pagemap_scan)
        // After a new snapshot, take over the room of the last one first.
        .max_unused_warm_slots(0)
        .linear_memory_keep_resident(4 << 20)
        .table_keep_resident(1 << 20);

    let mut config = Config::new();
    config
        .allocation_strategy(InstanceAllocationStrategy::Pooling(pool))
        // The snapshot is large and has holes. Map it copy-on-write all the same.
        .memory_guaranteed_dense_image_size(u64::MAX)
        .wasm_exceptions(true) // setjmp/longjmp
        .epoch_interruption(true)
        .max_wasm_stack(8 << 20)
        .async_stack_size(10 << 20);
    Engine::new(&config)
}

/// Dirty an instance, drop it, and see whether the next one starts pristine.
fn recycles_cleanly(engine: &Engine) -> Result<bool> {
    let module = Module::new(
        engine,
        r#"(module
            (memory (export "memory") 128)
            (table (export "table") 4096 funcref)
            (func (export "func"))
            (data (i32.const 1048576) "image"))"#,
    )?;
    const IMAGE: std::ops::Range<usize> = 1048576..1048581;
    for _ in 0..4 {
        let mut store = Store::new(engine, ());
        let instance = wasmtime::Instance::new(&mut store, &module, &[])?;
        let memory = instance.get_memory(&mut store, "memory").unwrap();
        let table = instance.get_table(&mut store, "table").unwrap();
        let func = instance.get_func(&mut store, "func").unwrap();

        let bytes = memory.data(&store);
        let zeros = |b: &[u8]| b.iter().all(|&b| b == 0);
        if &bytes[IMAGE] != b"image" || !zeros(&bytes[..IMAGE.start]) || !zeros(&bytes[IMAGE.end..]) {
            return Ok(false);
        }
        for i in 0..table.size(&store) {
            if !matches!(table.get(&mut store, i), Some(Ref::Func(None))) {
                return Ok(false);
            }
        }

        // Some pages alone, some in a row, some only read before.
        memory.data_mut(&mut store).iter_mut().step_by(3 * 4096).for_each(|b| *b = 0x5a);
        memory.data_mut(&mut store)[IMAGE.start - 9000..IMAGE.end + 9000].fill(0x5a);
        for i in (0..table.size(&store)).step_by(7) {
            table.set(&mut store, i, Ref::Func(Some(func)))?;
        }
    }
    Ok(true)
}

fn linker(engine: &Engine) -> Result<Linker<State>> {
    let mut linker = Linker::new(engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
    fn net(s: &mut State) -> Net<'_> {
        Net {
            sockets: WasiSocketsCtxView { ctx: s.wasi.sockets(), table: &mut s.table },
            policy: &s.net,
            clients: &s.clients,
            activity: &mut s.activity,
        }
    }
    linker.allow_shadowing(true);
    ip_name_lookup::add_to_linker::<State, HasNet>(&mut linker, net)?;
    tcp::add_to_linker::<State, HasNet>(&mut linker, net)?;
    linker.allow_shadowing(false);
    tls::api::add_to_linker::<State, HasNet>(&mut linker, net)?;
    Php::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s)?;
    Ok(linker)
}

/// Every change of the settings leaves a file of 40 MB in the cache. Keep those that were used last.
fn tidy(cache: &Path) -> std::io::Result<()> {
    let mut files: Vec<_> = cache
        .read_dir()?
        .flatten()
        .filter(|f| f.path().extension().is_some_and(|e| e == "cwasm"))
        .filter_map(|f| Some((f.metadata().ok()?.modified().ok()?, f.path())))
        .collect();
    files.sort();
    files.iter().rev().skip(16).for_each(|(_, file)| _ = std::fs::remove_file(file));
    Ok(())
}

impl Sandbox {
    /// Join the parts of the box, start PHP, let it serve `warmup`, and freeze it there.
    ///
    /// With `cache`, for a single run, the compiled result is kept in that directory. It must
    /// depend on nothing but the arguments, so not on a warm-up that ran an app.
    pub async fn new(
        box_dir: &Path,
        grants: Grants,
        ini: String,
        warmup: Vec<Request>,
        mode: Mode,
        cache: Option<&Path>,
    ) -> Result<(Self, BuildTimes)> {
        let databases = Arc::new(Databases::new(&grants)?);
        let clients = Arc::new(Clients::new(&grants.allow_insecure_tls));
        let engine = engine(&grants, cache.is_none())?;
        let linker = linker(&engine)?;
        let parts = parts::read(box_dir)?;
        let rules = match &grants.rules {
            Some(file) => Some(Arc::new(Rules::load(file, cache).await?)),
            None => None,
        };
        let interactive = cache.is_some();
        let current = RwLock::new(None);
        let mut sandbox =
            Self { engine, linker, bytes: vec![], warmup, mode, interactive, grants, ini, databases, clients, rules, current };

        let cached = cache.map(|dir| {
            let mut h = std::hash::DefaultHasher::new();
            (&parts, &sandbox.ini, mode as u8).hash(&mut h);
            sandbox.engine.precompile_compatibility_hash().hash(&mut h);
            dir.join(format!("{:016x}.cwasm", h.finish()))
        });
        if let Some(file) = cached.as_deref().filter(|f| f.is_file()) {
            let _ = std::fs::File::open(file).and_then(|f| f.set_modified(SystemTime::now())); // for tidy()
            // SAFETY: this is machine code that phox wrote. Whoever can write to the cache
            // directory can run code as us, so it has to be as private as phox itself.
            match unsafe { Component::deserialize_file(&sandbox.engine, file) } {
                Ok(component) => {
                    sandbox.start_from(&component, Scripts::default())?;
                    return Ok((sandbox, BuildTimes::default()));
                }
                Err(e) if file.is_file() => return Err(e),
                Err(_) => {} // another phox has tidied up just now
            }
        }

        sandbox.bytes = parts::join(&parts)?;
        let (component, scripts, times) = sandbox.build().await?;
        if let Some(file) = cached {
            // Rename into place, as another phox may be doing the same.
            let temp = file.with_extension(std::process::id().to_string());
            std::fs::create_dir_all(file.parent().unwrap())?;
            std::fs::write(&temp, component.serialize()?)?;
            std::fs::rename(temp, &file)?;
            tidy(file.parent().unwrap())?;
        }
        sandbox.start_from(&component, scripts)?;
        give_memory_back();
        Ok((sandbox, times))
    }

    async fn build(&self) -> Result<(Component, Scripts, BuildTimes)> {
        let mut times = BuildTimes::default();
        let mut scripts = Scripts::default();
        let start = Instant::now();
        let snapshot = if self.mode == Mode::Clone {
            let mut store = self.store(false, None)?;
            Wizer::new()
                .init_func("seal")
                .keep_init_func(true) // the component still refers to it
                .run_component(&mut store, &self.bytes, async |store, component| {
                    let instance = self.linker.instantiate_async(&mut *store, component).await?;
                    let php = Php::new(&mut *store, &instance)?;
                    php.call_init(&mut *store).await?;
                    scripts = self.warm_up(&php, store).await?;
                    Ok(instance)
                })
                .await
                .context("cannot take the snapshot")?
                .0
        } else {
            self.bytes.clone()
        };
        times.snapshot = start.elapsed();

        let start = Instant::now();
        let component = Component::new(&self.engine, &snapshot)?;
        times.compile = start.elapsed();
        Ok((component, scripts, times))
    }

    /// Returns the PHP files that are compiled now.
    async fn warm_up(&self, php: &Php, store: &mut Store<State>) -> Result<Scripts> {
        let (dirs, timeout) = (self.grants.dirs()?, self.warmup_timeout());
        let mut scripts = Scripts::default();
        // Some apps write PHP files the first time. Go round again until all files are older
        // than what PHP compiled, but not forever.
        for _ in 0..3 {
            let start = SystemTime::now();
            let mut again = scripts.without_stamp();
            for request in &self.warmup {
                let r = handle(php, store, request, &std::mem::take(&mut again), timeout).await?;
                if r.status >= 500 {
                    bail!("warm-up request {} failed with status {}", request.uri, r.status);
                }
            }
            scripts.note(php.call_scripts(&mut *store).await?, start, &dirs);
            if scripts.without_stamp().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(scripts)
    }

    fn warmup_timeout(&self) -> Duration {
        self.grants.timeout().max(Duration::from_secs(60))
    }

    fn start_from(&self, component: &Component, scripts: Scripts) -> Result<()> {
        let pre = PhpPre::new(self.linker.instantiate_pre(component)?)?;
        *self.current.write().unwrap() = Some(Arc::new(Start { pre, scripts }));
        Ok(())
    }

    fn current(&self) -> Arc<Start> {
        self.current.read().unwrap().clone().unwrap()
    }

    pub async fn instance(&self) -> Result<Instance> {
        let tmp = if self.grants.allow_tmp { Some(TempDir::new()?) } else { None };
        let start = self.current();
        let mut store = self.store(true, tmp.as_ref())?;
        let php = start.pre.instantiate_async(&mut store).await?;
        if self.mode != Mode::Clone {
            php.call_init(&mut store).await?;
        }
        Ok(Instance { store, php, changed: start.scripts.changed(), _tmp: tmp })
    }

    /// Take a new snapshot whenever files have changed and then stayed the same for `quiet`.
    /// Requests go on with the old one until the new one is there.
    pub async fn refresh(self: Arc<Self>, quiet: Duration) {
        let mut patience = Patience::new(quiet, Instant::now());
        loop {
            tokio::time::sleep((quiet / 4).min(Duration::from_secs(1))).await;
            if !patience.is_over(self.current().scripts.changes(), Instant::now()) {
                continue;
            }
            let start = Instant::now();
            let result = self.clone().rebuild().await;
            give_memory_back();
            match result {
                Ok(()) => eprintln!("phox: files changed, took a new snapshot in {:.2?}", start.elapsed()),
                Err(e) => eprintln!("phox: files changed, but the old snapshot stays: {e:?}"),
            }
            patience.renew(Instant::now(), start.elapsed());
        }
    }

    /// On threads of its own, which only get what the requests leave of the CPU.
    async fn rebuild(self: Arc<Self>) -> Result<()> {
        let pool = rayon::ThreadPoolBuilder::new()
            .start_handler(|_| be_nice())
            .panic_handler(|_| {}) // it has been printed, and `done` is dropped
            .build()?;
        let (done, result) = tokio::sync::oneshot::channel();
        let runtime = tokio::runtime::Handle::current();
        pool.spawn(move || {
            let built = runtime.block_on(self.build());
            let _ = done.send(built.and_then(|(component, scripts, _)| self.start_from(&component, scripts)));
        });
        result.await?
    }

    /// Wait until the databases are rid of all requests.
    pub async fn close(&self) {
        self.databases.close().await;
    }

    fn store(&self, live: bool, tmp: Option<&TempDir>) -> Result<Store<State>> {
        let net = NetPolicy::new(if live { &self.grants.allow_net } else { &[] }, self.rules.clone());
        let net = Arc::new(net);
        let mut wasi = WasiCtxBuilder::new();
        for (dir, write) in self.grants.dirs()? {
            let perms = if write { FsPerms::ReadWrite } else { FsPerms::ReadOnly };
            wasi.preopened_dir(&dir, dir.to_string_lossy(), perms)?;
        }
        if let Some(tmp) = tmp {
            wasi.preopened_dir(&tmp.0, "/tmp", FsPerms::ReadWrite)?;
        }
        // Secrets and the network are for real requests. They have no place in a snapshot.
        if live {
            for name in &self.grants.allow_env {
                if let Ok(value) = std::env::var(name) {
                    wasi.env(name, value);
                }
            }
        }
        if self.interactive && live {
            wasi.inherit_stderr();
        }
        let check = net.clone();
        wasi.allow_tcp(true).allow_udp(false).allow_ip_name_lookup(true).socket_addr_check(move |addr, use_| {
            let ok = check.allows(addr, use_);
            Box::pin(async move { ok })
        });

        let mut store = Store::new(
            &self.engine,
            State {
                wasi: wasi.build(),
                table: ResourceTable::new(),
                databases: self.databases.clone(),
                connections: 0,
                limits: StoreLimitsBuilder::new().memory_size(self.grants.memory << 20).build(),
                net,
                clients: self.clients.clone(),
                activity: Activity::default(),
                ini: self.ini.clone(),
                deadline: Instant::now() + self.warmup_timeout(),
                php_deadline: None,
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|ctx| {
            let s = ctx.data();
            let now = Instant::now();
            if now >= s.deadline || s.php_deadline.is_some_and(|d| now >= d) {
                return Err(wasmtime::Error::new(TimedOut));
            }
            Ok(UpdateDeadline::Yield(1))
        });
        Ok(store)
    }
}

impl Instance {
    pub async fn handle(&mut self, request: &Request, timeout: Duration) -> Result<Response> {
        let changed = std::mem::take(&mut self.changed);
        handle(&self.php, &mut self.store, request, &changed, timeout).await
    }
}

async fn handle(
    php: &Php,
    store: &mut Store<State>,
    request: &Request,
    changed: &[String],
    timeout: Duration,
) -> Result<Response> {
    store.data_mut().deadline = Instant::now() + timeout;
    store.data_mut().php_deadline = None;
    let address = request.server.iter().find(|f| f.name == "REMOTE_ADDR").map(|f| String::from_utf8_lossy(&f.value));
    store.data().net.set_subject(json!({
        "script": request.script, "method": request.method, "uri": request.uri, "address": address,
    }));
    // The epoch callback ends busy PHP code. This ends a wait inside the host, such as
    // for a database that does not answer.
    match tokio::time::timeout(timeout, php.call_handle(store, request, changed)).await {
        Ok(result) => result,
        Err(_) => Err(wasmtime::Error::new(TimedOut)),
    }
}

/// The compiler uses hundreds of MiB, and malloc keeps them unless told otherwise.
fn give_memory_back() {
    // SAFETY: no preconditions.
    unsafe { libc::malloc_trim(0) };
}

/// Let all other threads go first, from now on.
fn be_nice() {
    // SAFETY: no preconditions. On Linux, 0 is the calling thread alone.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phox_only_settles_on_an_engine_that_recycles_cleanly() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            grants: Grants,
        }
        let grants = <Cli as clap::Parser>::parse_from(["phox"]).grants;
        assert!(recycles_cleanly(&engine(&grants, true).unwrap()).unwrap());
    }
}
