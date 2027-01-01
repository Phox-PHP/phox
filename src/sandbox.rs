//! The engine, the snapshot, and the instances that requests run in.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use wasmtime::component::{Component, HasSelf, InstancePre, Linker, ResourceTable};
use wasmtime::{
    Config, Enabled, Engine, InstanceAllocationStrategy, Module, PoolingAllocationConfig, Ref, Result, Store,
    StoreLimits, StoreLimitsBuilder, UpdateDeadline, bail, error::Context,
};
use wasmtime_wasi::p2::bindings::sockets::ip_name_lookup;
use wasmtime_wasi::sockets::WasiSocketsCtxView;
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wizer::Wizer;

use crate::database::Databases;
use crate::parts;
use crate::policy::{Dns, Grants, HasDns, NetPolicy};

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
    lookups: HashMap<u32, Vec<Option<u16>>>,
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
        // The script chose these bytes. They must not forge log lines or talk to the terminal.
        let mut line = String::from("[php] ");
        for c in String::from_utf8_lossy(&message).chars() {
            if c.is_control() { line.extend(c.escape_default()) } else { line.push(c) }
        }
        eprintln!("{line}");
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
    /// One instance for all requests, as PHP-FPM's workers are.
    Reuse,
}

pub struct Sandbox {
    engine: Engine,
    pre: PhpPre<State>,
    snapshotted: bool,
    /// Run by a person in a terminal, who wants to see what PHP writes to php://stderr.
    interactive: bool,
    grants: Grants,
    ini: String,
    databases: Arc<Databases>,
    pub built: BuildTimes,
}

#[derive(Default)]
pub struct BuildTimes {
    pub snapshot: Duration,
    pub compile: Duration,
}

pub struct Instance {
    store: Store<State>,
    php: Php,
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
    linker.allow_shadowing(true);
    ip_name_lookup::add_to_linker::<State, HasDns>(&mut linker, |s| Dns {
        policy: &s.net,
        pending: &mut s.lookups,
        sockets: WasiSocketsCtxView { ctx: s.wasi.sockets(), table: &mut s.table },
    })?;
    linker.allow_shadowing(false);
    Php::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s)?;
    Ok(linker)
}

impl Sandbox {
    /// Join the parts of the box, start PHP, let it serve `warmup`, and freeze it there.
    ///
    /// With `cache`, for a single run, the compiled result is kept in that directory. It must
    /// depend on nothing but the arguments, so not on a warm-up that ran an app.
    pub async fn new(
        parts: &Path,
        grants: Grants,
        ini: String,
        warmup: &[Request],
        mode: Mode,
        cache: Option<&Path>,
    ) -> Result<Self> {
        let databases = Arc::new(Databases::new(&grants)?);
        let engine = engine(&grants, cache.is_none())?;
        let linker = linker(&engine)?;
        let parts = parts::read(parts)?;
        let mut built = BuildTimes::default();

        let cached = cache.map(|dir| {
            let mut h = std::hash::DefaultHasher::new();
            (&parts, &ini, mode as u8).hash(&mut h);
            engine.precompile_compatibility_hash().hash(&mut h);
            dir.join(format!("{:016x}.cwasm", h.finish()))
        });
        if let Some(file) = cached.as_deref().filter(|f| f.is_file()) {
            // SAFETY: this is machine code that phox wrote. Whoever can write to the cache
            // directory can run code as us, so it has to be as private as phox itself.
            let component = unsafe { Component::deserialize_file(&engine, file)? };
            let pre = PhpPre::new(linker.instantiate_pre(&component)?)?;
            return Ok(Self { pre, engine, snapshotted: mode == Mode::Clone, interactive: cache.is_some(), grants, ini, databases, built });
        }

        let bytes = parts::join(&parts)?;
        let start = Instant::now();
        let bytes = if mode == Mode::Clone {
            let mut store = store(&engine, &grants, &ini, &databases, false, false, None)?;
            let snapshot = Wizer::new()
                .init_func("seal")
                .keep_init_func(true) // the component still refers to it
                .run_component(&mut store, &bytes, async |store, component| {
                    let instance = linker.instantiate_async(&mut *store, component).await?;
                    let php = Php::new(&mut *store, &instance)?;
                    php.call_init(&mut *store).await?;
                    for request in warmup {
                        let r = php.call_handle(&mut *store, request).await?;
                        if r.status >= 500 {
                            bail!("warm-up request {} failed with status {}", request.uri, r.status);
                        }
                    }
                    Ok(instance)
                })
                .await
                .context("cannot take the snapshot")?
                .0;
            built.snapshot = start.elapsed();
            snapshot
        } else {
            bytes
        };

        let start = Instant::now();
        let component = Component::new(&engine, &bytes)?;
        built.compile = start.elapsed();
        if let Some(file) = cached {
            // Rename into place, as another phox may be doing the same.
            let temp = file.with_extension(std::process::id().to_string());
            std::fs::create_dir_all(file.parent().unwrap())?;
            std::fs::write(&temp, component.serialize()?)?;
            std::fs::rename(temp, file)?;
        }
        // The compiler used hundreds of MiB, and malloc keeps them unless told otherwise.
        // SAFETY: no preconditions.
        unsafe { libc::malloc_trim(0) };
        let pre: InstancePre<State> = linker.instantiate_pre(&component)?;
        Ok(Self { pre: PhpPre::new(pre)?, engine, snapshotted: mode == Mode::Clone, interactive: cache.is_some(), grants, ini, databases, built })
    }

    pub async fn instance(&self) -> Result<Instance> {
        let tmp = if self.grants.allow_tmp { Some(TempDir::new()?) } else { None };
        let mut store = store(&self.engine, &self.grants, &self.ini, &self.databases, true, self.interactive, tmp.as_ref())?;
        let php = self.pre.instantiate_async(&mut store).await?;
        if !self.snapshotted {
            php.call_init(&mut store).await?;
        }
        Ok(Instance { store, php, _tmp: tmp })
    }

    /// Wait until the databases are rid of all requests.
    pub async fn close(&self) {
        self.databases.close().await;
    }
}

impl Instance {
    pub async fn handle(&mut self, request: &Request, timeout: Duration) -> Result<Response> {
        self.store.data_mut().deadline = Instant::now() + timeout;
        self.store.data_mut().php_deadline = None;
        // The epoch callback ends busy PHP code. This ends a wait inside the host, such as
        // for a database that does not answer.
        match tokio::time::timeout(timeout, self.php.call_handle(&mut self.store, request)).await {
            Ok(result) => result,
            Err(_) => Err(wasmtime::Error::new(TimedOut)),
        }
    }
}

fn store(
    engine: &Engine,
    grants: &Grants,
    ini: &str,
    databases: &Arc<Databases>,
    live: bool,
    interactive: bool,
    tmp: Option<&TempDir>,
) -> Result<Store<State>> {
    let net = Arc::new(NetPolicy::new(if live { &grants.allow_net } else { &[] }));
    let mut wasi = WasiCtxBuilder::new();
    for (dir, write) in grants.dirs()? {
        let perms = if write { FsPerms::ReadWrite } else { FsPerms::ReadOnly };
        wasi.preopened_dir(&dir, dir.to_string_lossy(), perms)?;
    }
    if let Some(tmp) = tmp {
        wasi.preopened_dir(&tmp.0, "/tmp", FsPerms::ReadWrite)?;
    }
    // Secrets and the network are for real requests. They have no place in a snapshot.
    if live {
        for name in &grants.allow_env {
            if let Ok(value) = std::env::var(name) {
                wasi.env(name, value);
            }
        }
    }
    if interactive {
        wasi.inherit_stderr();
    }
    let check = net.clone();
    wasi.allow_tcp(true).allow_udp(false).allow_ip_name_lookup(true).socket_addr_check(move |addr, use_| {
        let ok = check.allows(addr, use_);
        Box::pin(async move { ok })
    });

    let mut store = Store::new(
        engine,
        State {
            wasi: wasi.build(),
            table: ResourceTable::new(),
            databases: databases.clone(),
            connections: 0,
            limits: StoreLimitsBuilder::new().memory_size(grants.memory << 20).build(),
            net,
            lookups: HashMap::new(),
            ini: ini.to_owned(),
            deadline: Instant::now() + grants.timeout().max(Duration::from_secs(60)),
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
