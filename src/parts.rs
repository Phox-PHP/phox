//! A box comes in parts: PHP, curl and the C library, each a file of its own, so that each can
//! be updated alone. Here they become one component. They share one memory, so this keeps
//! updates apart, not bugs.
#![forbid(unsafe_code)]

use std::path::Path;

use wasmparser::{KnownCustom, Parser, Payload};
use wasmtime::{Result, bail, error::Context, format_err};

/// The stack inside the box. It shares the memory too.
const STACK: u32 = 8 << 20;

#[derive(Hash)]
pub struct Part {
    name: String,
    bytes: Vec<u8>,
}

/// Every `.so` in a directory, always in the same order.
pub fn read(dir: &Path) -> Result<Vec<Part>> {
    let mut parts = Vec::new();
    for entry in dir.read_dir().with_context(|| format!("cannot open the box {}", dir.display()))? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "so") {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let bytes = std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
            parts.push(Part { name, bytes });
        }
    }
    parts.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(parts)
}

pub fn join(parts: &[Part]) -> Result<Vec<u8>> {
    let libc = parts.iter().find(|p| p.name == "libc.so").context("the box has no libc.so")?;
    let compiler = compiler(libc)?;
    let mut linker = wit_component::Linker::default();
    linker.stack_size(STACK);
    for part in parts {
        // Structures such as `struct stat` have to look the same to all of them, and nothing
        // else would notice if they did not.
        let other = self::compiler(part)?;
        if other != compiler {
            bail!("{} was built with {other}, but libc.so with {compiler}", part.name);
        }
        linker.library(&part.name, &part.bytes, false).map_err(|e| format_err!("{}: {e:#}", part.name))?;
    }
    linker.encode().map_err(|e| format_err!("the parts of the box do not fit together: {e:#}"))
}

/// The compiler writes its exact version into every file.
fn compiler(part: &Part) -> Result<String> {
    for payload in Parser::new(0).parse_all(&part.bytes) {
        let Payload::CustomSection(section) = payload.with_context(|| format!("{} is damaged", part.name))? else {
            continue;
        };
        let KnownCustom::Producers(fields) = section.as_known() else { continue };
        for field in fields {
            let field = field?;
            if field.name == "processed-by" {
                let tools = field.values.into_iter().collect::<Result<Vec<_>, _>>()?;
                return Ok(tools.iter().map(|t| format!("{} {}", t.name, t.version)).collect::<Vec<_>>().join(", "));
            }
        }
    }
    bail!("{} does not say which compiler built it", part.name)
}
