# phox: Wasmtime experiment

PHP is hard to make safe, so this makes its surroundings safe instead. PHP 8.5.14 is compiled
to WebAssembly and runs inside a Rust program that embeds [Wasmtime](https://wasmtime.dev).
The script gets nothing by default. It can read a file, reach a host or see a variable only if
you grant it, and there is no way to start a process at all.

This is an experiment to find out if the idea holds. It is not ready to protect anything.

## Try it

```sh
php/fetch.sh && php/configure.sh && php/build.sh && php/link.sh   # x86-64 Linux, a few minutes
cargo build --release

target/release/phox run examples/probe.php                        # tries to get out
target/release/phox serve --app examples/site --warmup /          # http://127.0.0.1:8080
cargo test --release                                              # attacks the box
```

| Grant | Effect |
|---|---|
| `--allow-read DIR` | read a directory (`run` grants the script's own, `serve` the app's) |
| `--allow-write DIR` | read and write a directory |
| `--allow-tmp` | an empty `/tmp` for each request, deleted afterwards. Uploads need it |
| `--allow-net HOST[:PORT]` | connect to a host over TCP |
| `--allow-env NAME` | see an environment variable |
| `--memory MIB`, `--timeout SECONDS` | hard limits that PHP cannot raise |

## How it works

1. phox starts PHP once and lets it answer the `--warmup` requests, so that opcache is full.
2. It freezes PHP's whole memory at that point and compiles it into a new module.
3. Every request gets a copy-on-write clone of that memory, and the clone is thrown away.

So a request cannot leave anything behind for the next one, and a crash ends one request only.
Grants for the network and the environment apply to requests, not to the warm-up. Those
secrets never get into the snapshot.

- `src/policy.rs`: the grants. A name is only sent to a DNS server if it was granted.
- `src/sandbox.rs`: the engine, the snapshot, the clones and the limits.
- `php/phox_sapi.c`: how PHP and the host talk. `wit/phox.wit` is the interface.
- `php/patches/`: the changes to PHP itself. `php/compat/`: Unix calls that WASI lacks.

## Measurements

Ryzen 7 5700X, Linux 7.3.9, against native PHP 8.5.14 on the same machine. Medians.

A Symfony 7.4 page (router, container, Twig, 200 table rows), without HTTP:

| | ms |
|---|---|
| start PHP for each request | 113 |
| clone the snapshot | 4.7 |
| clone the snapshot, Wasmtime with a fix for [#15395][15395] | 3.0 to 3.2 |
| reuse one instance, without isolation between requests | 2.8 |

The same page over HTTP (`ab`, native is `php -S` with opcache and 16 workers), requests/s:

| connections | native | phox | phox, Wasmtime with the fix |
|---|---|---|---|
| 1 | 684 | 180 | 260 |
| 16 | 5846 | 1085 | 1815 |

Pure computation, ms:

| | native | phox | |
|---|---|---|---|
| function calls | 32 | 125 | 3.9x |
| floating point loop | 83 | 223 | 2.7x |
| strings and arrays | 69 | 114 | 1.7x |
| regular expressions | 2.4 | 32 | 13x (2.1x without PCRE's JIT) |

`phox run` on a hello world takes 19 ms, `php` takes 12 ms. `phox serve` takes 285 MiB when
idle, and about 800 MiB with 16 busy connections.

## What is missing

- **Fast resets are off on Linux 7.3 and later.** Wasmtime asks the kernel which pages an
  instance wrote. Newer kernels answer "none", and then memory would leak from one request to
  the next ([#15395][15395], open as of 2027-01-01). phox tests this when it starts and falls
  back to the slow way. The fix discussed there is to drop `Categories::WRITTEN` from the
  filter in `reset_with_pagemap`.
- **Extensions.** There is ctype, fileinfo, filter, json, mbstring, opcache, pcre, random,
  session, spl and tokenizer. There is no database driver, curl, openssl (so no TLS), dom, gd
  or intl.
- **Fibers** throw an error. WebAssembly cannot switch stacks yet.
- **A timeout is a hard stop.** Shutdown functions and destructors do not run.
- **A granted name can point anywhere**, also at `127.0.0.1` or a cloud's metadata address.
  Only grant names whose DNS you trust.
- **No quota** on what is written to `/tmp` or to a granted directory.
- `size_t` has 32 bits here. PHP is not tested much that way, and a bug could corrupt a
  request's own memory. It stays inside the box.
- An app's own holes are still there. SQL injection works as well as ever on a database that
  the app may use.
- You trust Wasmtime and its compiler instead of PHP. It is much smaller, but it has had bugs.

[15395]: https://github.com/bytecodealliance/wasmtime/issues/15395
