//! The operator's rules, in Boa. phox compiles this to WebAssembly, lets it read the rules, and
//! makes a copy of it for each decision. All it can ask of phox is the time and random numbers.

use std::cell::RefCell;
use std::rc::Rc;

use boa_engine::context::time::{Clock, JsInstant};
use boa_engine::context::{Context, ContextBuilder};
use boa_engine::{JsObject, JsValue, Source, js_string};

#[link(wasm_import_module = "phox")]
unsafe extern "C" {
    /// Milliseconds since 1970.
    safe fn now() -> f64;
    fn random(into: *mut u8, length: usize);
}

#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(into: *mut u8, length: usize) -> Result<(), getrandom::Error> {
    unsafe { random(into, length) };
    Ok(())
}

struct HostClock;
impl Clock for HostClock {
    fn now(&self) -> JsInstant {
        let ms = self.system_time_millis().max(0) as u64;
        JsInstant::new(ms / 1000, (ms % 1000) as u32 * 1_000_000)
    }
    fn system_time_millis(&self) -> i64 {
        now() as i64
    }
}

thread_local! {
    /// The engine, and the function in prelude.js that answers questions.
    static ENGINE: RefCell<Option<(Context, JsObject)>> = const { RefCell::new(None) };
}

/// Room for phox to write to. The next call takes it over.
#[unsafe(no_mangle)]
extern "C" fn reserve(length: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; length].into_boxed_slice()).cast()
}

/// # Safety
/// The bytes have to come from `reserve`, and be used once.
unsafe fn take(bytes: *mut u8, length: usize) -> Vec<u8> {
    unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(bytes, length)) }.into_vec()
}

/// An address and a length, for phox to read.
fn give(text: String) -> u64 {
    let text = Box::leak(text.into_bytes().into_boxed_slice());
    (text.as_ptr() as u64) << 32 | text.len() as u64
}

/// Read the rules. Returns what is wrong with them, or nothing.
///
/// # Safety
/// As for `take`.
#[unsafe(no_mangle)]
unsafe extern "C" fn load(bytes: *mut u8, length: usize) -> u64 {
    let rules = unsafe { take(bytes, length) };
    let result = (|| {
        let mut context = ContextBuilder::new().clock(Rc::new(HostClock)).build()?;
        let ask = context.eval(Source::from_bytes(include_str!("prelude.js")))?;
        let ask = ask.as_object().expect("the prelude returns a function");
        context.eval(Source::from_bytes(&rules))?;
        context.run_jobs()?;
        Ok::<_, boa_engine::JsError>((context, ask))
    })();
    match result {
        Ok(engine) => {
            ENGINE.set(Some(engine));
            give(String::new())
        }
        Err(e) => give(e.to_string()),
    }
}

/// Wizer calls this before it freezes everything.
#[unsafe(no_mangle)]
extern "C" fn seal() {}

/// Ask the rules. Returns JSON, or what went wrong with the engine itself. Without a question,
/// this is about how many rules there are.
///
/// # Safety
/// As for `take`.
#[unsafe(no_mangle)]
unsafe extern "C" fn ask(bytes: *mut u8, length: usize) -> u64 {
    let question = unsafe { take(bytes, length) };
    ENGINE.with_borrow_mut(|engine| {
        let Some((context, ask)) = engine else { return give(String::new()) };
        let question = match std::str::from_utf8(&question) {
            Ok("") | Err(_) => JsValue::null(),
            Ok(text) => js_string!(text).into(),
        };
        give(match ask.call(&JsValue::undefined(), &[question], context) {
            Ok(answer) => answer.as_string().map(|s| s.to_std_string_escaped()).unwrap_or_default(),
            // No rule can catch these, such as too much recursion.
            Err(e) => e.to_string().lines().next().unwrap_or_default().into(),
        })
    })
}
