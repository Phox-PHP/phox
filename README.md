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
| `--allow-db NAME=VARIABLE` | use a MySQL or MariaDB database, see below |
| `--db-connections N` | the most connections to each database, 16 by default |
| `--memory MIB`, `--timeout SECONDS` | hard limits that PHP cannot raise |

## How it works

1. phox starts PHP once and lets it answer the `--warmup` requests, so that opcache is full.
2. It freezes PHP's whole memory at that point and compiles it into a new module.
3. Every request gets a copy-on-write clone of that memory, and the clone is thrown away.

So a request cannot leave anything behind for the next one, and a crash ends one request only.
Grants for the network and the environment apply to requests, not to the warm-up. Those
secrets never get into the snapshot. Databases do work during the warm-up, so what it reads
can stay in the snapshot. Only warm up with pages that anyone may see.

- `src/policy.rs`: the grants. A name is only sent to a DNS server if it was granted.
- `src/sandbox.rs`: the engine, the snapshot, the clones and the limits.
- `src/database.rs`: the database grants and the connections that outlive a request.
  `src/mysql.rs`: the client side of MySQL's protocol. Neither has any `unsafe`.
- `php/pdo_mysql.c`: the PDO driver, which only passes queries and rows on.
- `php/phox_sapi.c`: how PHP and the host talk. `wit/phox.wit` is the interface.
- `php/patches/`: the changes to PHP itself. `php/compat/`: Unix calls that WASI lacks.

## Databases

```sh
export MAIN_DB='mysql://app:password@127.0.0.1:3306/shop'
target/release/phox serve --app examples/site --allow-db main=MAIN_DB
```

```php
$db = new PDO('mysql:host=main;charset=utf8mb4');
```

The grant's name takes the place of the host. PHP never learns the address or the password,
and cannot open a connection of its own. A password, port or socket that it passes is ignored.
A user other than the one in the grant is refused, as the app may count on fewer rights.

The connections belong to phox and stay open, and a request borrows one. Afterwards phox logs
in again on that connection (`COM_CHANGE_USER`), and the server drops what the request did to
it: open transactions, locks, temporary tables, variables. Three things survive that in
MySQL 8.4 or MariaDB 11.8, so phox clears them itself: active roles, the optimizer trace and
the query profiles. If any of it fails, the connection is closed. If a request dies with a
query still running, phox kills the query.

PHP 8.5.14's own tests for this driver, 305 of them, on MySQL 8.4: 294 pass in native PHP and
282 in phox. The ones that only pass in native PHP:

- 5 want `LOAD DATA LOCAL`. phox never offers it, as the server could then ask for files.
- 2 use gbk or gb18030. Those are refused, along with big5, cp932 and sjis: a character can
  end in the byte of a backslash there, which makes escaping text a trap.
- 1 passes another user and a wrong port, 1 looks for the client's name on the server, and
  1 reads the results of one statement through another.
- 3 need an extension that is not there. One of them passes without that requirement.

Doctrine DBAL 4.6 and Laravel's database layer 13.50 gave the same output as in native PHP.

The tests that attack a database need a server of their own: see `tests/database.rs`.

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

A MySQL on the same machine, µs:

| | native | native, persistent | phox |
|---|---|---|---|
| connect | 455 | 109 | 32 |
| 50 prepared queries of one row | 4377 | 4503 | 4851 |
| fetch 10,000 rows of 6 columns | 7748 | 7746 | 10648 |
| quote 1000 strings | 72 | 76 | 462 |

A page that connects and reads one row takes 0.83 ms in phox, and one without a database 0.49.
With 16 at a time that is 3249 and 3791 requests/s. Cleaning happens after the response.

`phox run` on a hello world takes 19 ms, `php` takes 12 ms. `phox serve` takes 285 MiB when
idle, and about 800 MiB with 16 busy connections.

## What is missing

- **Fast resets are off on Linux 7.3 and later.** Wasmtime asks the kernel which pages an
  instance wrote. Newer kernels answer "none", and then memory would leak from one request to
  the next ([#15395][15395], open as of 2027-01-01). phox tests this when it starts and falls
  back to the slow way. The fix discussed there is to drop `Categories::WRITTEN` from the
  filter in `reset_with_pagemap`.
- **Extensions.** There is ctype, fileinfo, filter, json, mbstring, opcache, pcre, random,
  session, spl, tokenizer and PDO for MySQL. There is no mysqli, other database, curl, openssl
  (so no TLS), dom, gd or intl.
- **No TLS to the database.** Use it on the same machine or a network you trust.
- **A database user with many rights can still do harm**, such as changing settings of the
  whole server or reading other connections' queries in `performance_schema`. Give each app
  a user of its own that can use its own tables and nothing else.
- Killing a query takes a second connection to the same server. Behind a load balancer it may
  reach another one.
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
