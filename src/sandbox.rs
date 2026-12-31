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
    Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, Result, Store,
    StoreLimits, StoreLimitsBuilder, UpdateDeadline, bail, error::Context,
};
use wasmtime_wasi::p2::bindings::sockets::ip_name_lookup;
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::sockets::WasiSocketsCtxView;
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wizer::Wizer;

use crate::policy::{Dns, Grants, HasDns, NetPolicy};

mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "php",
        exports: { default: async },
    });
}
pub use bindings::phox::php::types::{Field, Request, Response};
use bindings::{Php, PhpPre};

/// How often a running instance looks at the clock.
const TICK: Duration = Duration::from_millis(5);

/// Everything the host knows about one instance.
struct State {
    wasi: WasiCtx,
    table: ResourceTable,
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
        eprintln!("[php] {}", String::from_utf8_lossy(&message));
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
    grants: Grants,
    ini: String,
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

pub fn engine(grants: &Grants) -> Result<Engine> {
    let memory = grants.memory << 20;
    let mut pool = PoolingAllocationConfig::default();
    pool.total_component_instances(256)
        .total_core_instances(1024)
        .total_memories(256)
        .total_tables(1024)
        .total_stacks(256)
        .max_component_instance_size(4 << 20)
        .max_core_instance_size(4 << 20)
        .max_memory_size(memory)
        .table_elements(100_000)
        // Reset this much with memset instead of madvise + page faults.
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
    let engine = Engine::new(&config)?;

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
    /// Start PHP, let it serve `warmup`, and freeze it there.
    ///
    /// With `cache`, the compiled result is kept in that directory. Only use it if the result
    /// depends on nothing but the arguments, so not after a warm-up that ran an app.
    pub async fn new(
        wasm: &Path,
        grants: Grants,
        ini: String,
        warmup: &[Request],
        mode: Mode,
        cache: Option<&Path>,
    ) -> Result<Self> {
        let engine = engine(&grants)?;
        let linker = linker(&engine)?;
        let bytes = std::fs::read(wasm).with_context(|| format!("cannot read {}", wasm.display()))?;
        let mut built = BuildTimes::default();

        let cached = cache.map(|dir| {
            let mut h = std::hash::DefaultHasher::new();
            (&bytes, &ini, mode as u8).hash(&mut h);
            engine.precompile_compatibility_hash().hash(&mut h);
            dir.join(format!("{:016x}.cwasm", h.finish()))
        });
        if let Some(file) = cached.as_deref().filter(|f| f.is_file()) {
            // SAFETY: this is machine code that phox wrote. Whoever can write to the cache
            // directory can run code as us, so it has to be as private as phox itself.
            let component = unsafe { Component::deserialize_file(&engine, file)? };
            let pre = PhpPre::new(linker.instantiate_pre(&component)?)?;
            return Ok(Self { pre, engine, snapshotted: mode == Mode::Clone, grants, ini, built });
        }

        let start = Instant::now();
        let bytes = if mode == Mode::Clone {
            let mut store = store(&engine, &grants, &ini, false, None)?;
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
        let pre: InstancePre<State> = linker.instantiate_pre(&component)?;
        Ok(Self { pre: PhpPre::new(pre)?, engine, snapshotted: mode == Mode::Clone, grants, ini, built })
    }

    pub async fn instance(&self) -> Result<Instance> {
        let tmp = if self.grants.allow_tmp { Some(TempDir::new()?) } else { None };
        let mut store = store(&self.engine, &self.grants, &self.ini, true, tmp.as_ref())?;
        let php = self.pre.instantiate_async(&mut store).await?;
        if !self.snapshotted {
            php.call_init(&mut store).await?;
        }
        Ok(Instance { store, php, _tmp: tmp })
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

fn store(engine: &Engine, grants: &Grants, ini: &str, live: bool, tmp: Option<&TempDir>) -> Result<Store<State>> {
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
        wasi.inherit_stderr();
    } else {
        wasi.stderr(MemoryOutputPipe::new(1 << 20));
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
