//! The operator's rules, in JavaScript. They narrow down what the grants allow.
//!
//! What a rule looks at comes from the box: a host, a path, headers. So the rules get a box of
//! their own, in which Boa runs (see rules/). It can do nothing but answer, has little memory
//! and little time, and each decision starts from the same state.
#![forbid(unsafe_code)]

use std::path::Path;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use wasmtime::{
    Cache, CacheConfig, Caller, Config, Engine, Extern, InstancePre, Linker, Module, Result, Store, StoreLimits, StoreLimitsBuilder, Trap,
    bail, error::Context,
};
use wasmtime_wizer::Wizer;

use crate::policy::printable;

const TICK: Duration = Duration::from_millis(5);
/// For one decision. They take less than a millisecond, if nobody wrote a slow regex.
const TIME: Duration = Duration::from_millis(250);
const TIME_TO_LOAD: Duration = Duration::from_secs(10);
const MEMORY: usize = 64 << 20;

pub struct Rules {
    engine: Engine,
    pre: InstancePre<StoreLimits>,
}

impl Rules {
    /// `engine` is the file that rules/build.sh makes. For the directory `cache`, the same goes
    /// as in `Sandbox::new`.
    pub async fn load(rules: &Path, cache: Option<&Path>) -> Result<Self> {
        const ENGINE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/.build/rules.wasm");
        let wasm = std::fs::read(ENGINE).with_context(|| format!("cannot open {ENGINE}, which rules/build.sh makes"))?;
        let rules_text = std::fs::read(rules).with_context(|| format!("cannot open {}", rules.display()))?;

        let mut config = Config::new();
        config.epoch_interruption(true).memory_guaranteed_dense_image_size(u64::MAX).max_wasm_stack(1 << 20);
        if let Some(dir) = cache {
            let mut cache = CacheConfig::new();
            cache.with_directory(std::path::absolute(dir.join("rules"))?);
            config.cache(Some(Cache::new(cache)?));
        }
        let engine = Engine::new(&config)?;
        let ticker = engine.weak();
        std::thread::spawn(move || {
            while let Some(engine) = ticker.upgrade() {
                engine.increment_epoch();
                drop(engine);
                std::thread::sleep(TICK);
            }
        });

        let mut linker = Linker::new(&engine);
        linker.func_wrap("phox", "now", || {
            SystemTime::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs_f64() * 1e3
        })?;
        linker.func_wrap("phox", "random", |mut caller: Caller<StoreLimits>, at: u32, length: u32| {
            let Some(Extern::Memory(memory)) = caller.get_export("memory") else { bail!("no memory") };
            let bytes = memory.data_mut(&mut caller).get_mut(at as usize..).and_then(|b| b.get_mut(..length as usize));
            rand::fill(bytes.context("not its memory")?);
            Ok(())
        })?;

        let mut store = store(&engine, TIME_TO_LOAD);
        let mut count = Value::Null;
        let snapshot = Wizer::new()
            .init_func("seal")
            .keep_init_func(true)
            .run(&mut store, &wasm, async |store, module| {
                // Only now, as Wizer has just compiled the engine, and that can take longer.
                store.set_epoch_deadline(ticks(TIME_TO_LOAD));
                let instance = linker.instantiate_async(&mut *store, module).await?;
                let error = call(&mut *store, &instance, "load", &rules_text)?;
                if !error.is_empty() {
                    bail!("{}", String::from_utf8_lossy(&error));
                }
                count = serde_json::from_slice(&call(&mut *store, &instance, "ask", b"")?)?;
                Ok(instance)
            })
            .await
            .with_context(|| format!("cannot use the rules in {}", rules.display()))?;
        if count["answer"] == 0 {
            bail!("there are no rules in {}, so nothing would be allowed", rules.display());
        }
        print_log(&count);
        let pre = linker.instantiate_pre(&Module::new(&engine, &snapshot)?)?;
        Ok(Self { engine, pre })
    }

    /// An error says why not.
    pub fn allow(&self, action: &Value, subject: &Value) -> Result<(), String> {
        let question = Value::from(vec![action.clone(), subject.clone()]).to_string();
        // Other requests should not have to wait behind a slow rule.
        let reply = tokio::task::block_in_place(|| {
            let mut store = store(&self.engine, TIME);
            let instance = self.pre.instantiate(&mut store)?;
            let reply = call(&mut store, &instance, "ask", question.as_bytes())?;
            serde_json::from_slice::<Value>(&reply).map_err(|_| wasmtime::Error::msg(printable(&String::from_utf8_lossy(&reply))))
        });
        let reply = reply.map_err(|e| match e.downcast_ref() {
            Some(Trap::Interrupt) => "a rule took too long".to_owned(),
            _ => format!("the rules failed: {e}"),
        })?;
        print_log(&reply);
        match (&reply["answer"], &reply["error"]) {
            (Value::String(yes), Value::Null) if yes == "yes" => Ok(()),
            (Value::String(_), Value::Null) => Err("a rule forbids it".into()),
            (_, Value::String(error)) => Err(format!("a rule failed: {error}")),
            _ => Err("no rule allows it".into()),
        }
    }
}

fn print_log(reply: &Value) {
    for line in reply["log"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        eprintln!("phox: rules: {}", printable(line));
    }
}

fn store(engine: &Engine, time: Duration) -> Store<StoreLimits> {
    let mut store = Store::new(engine, StoreLimitsBuilder::new().memory_size(MEMORY).build());
    store.limiter(|limits| limits);
    store.set_epoch_deadline(ticks(time));
    store
}

fn ticks(time: Duration) -> u64 {
    (time.as_millis() / TICK.as_millis()) as u64 + 1
}

/// Call one of the functions in rules/src/lib.rs that take bytes and return bytes.
fn call(store: &mut Store<StoreLimits>, instance: &wasmtime::Instance, name: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let memory = instance.get_memory(&mut *store, "memory").context("no memory")?;
    let length = u32::try_from(bytes.len())?;
    let at = instance.get_typed_func::<u32, u32>(&mut *store, "reserve")?.call(&mut *store, length)?;
    memory.write(&mut *store, at as usize, bytes)?;
    let reply = instance.get_typed_func::<(u32, u32), u64>(&mut *store, name)?.call(&mut *store, (at, length))?;
    let (at, length) = ((reply >> 32) as usize, reply as u32 as usize);
    Ok(memory.data(&*store).get(at..).and_then(|b| b.get(..length)).context("not its memory")?.to_vec())
}
