# phox

PHP is hard to make safe, so this makes its surroundings safe instead. PHP is compiled to WebAssembly,
in [versions from 5.3 to 8.6](https://github.com/Phox-PHP/components), and runs inside a Rust program
that embeds [Wasmtime](https://wasmtime.dev).
The script gets nothing by default. It can read a file, reach a host or see a variable only if
you grant it, and there is no way to start a process at all.

This is an early experiment. It is not ready to protect anything.

## Try it

```sh
# For x86-64 Linux, with Rust, curl and jq
./box.sh 8.5                                                      # downloads PHP
rules/build.sh                                                    # only for --rules
cargo build --release

target/release/phox run examples/probe.php                        # tries to get out
target/release/phox serve --app examples/site --warmup /          # http://127.0.0.1:8080
./test.sh                                                         # attacks the box
```

| Grant | Effect |
|---|---|
| `--allow-read DIR` | read a directory (`run` grants the script's own, `serve` the app's) |
| `--allow-write DIR` | read and write a directory |
| `--allow-tmp` | an empty `/tmp` for each request, deleted afterwards. Uploads need it, and so do bodies over 2 MB |
| `--allow-net HOST[:PORT]` | connect to a host over TCP, and say anything |
| `--allow-net https://HOST[:PORT]` | only send HTTP requests to this site. `*.example.com` and `*` work too |
| `--allow-insecure-tls HOST` | PHP may turn off the certificate check for this host |
| `--rules FILE` | ask your JavaScript about connections and requests, see [Rules](#rules) |
| `--allow-env NAME` | see an environment variable |
| `--allow-db NAME=VARIABLE` | use a MySQL or MariaDB database, see below |
| `--db-connections N` | the most connections to each database, 16 by default |
| `--memory MIB`, `--timeout SECONDS` | hard limits that PHP cannot raise |

`serve` has `--refresh-after SECONDS` too, see [Changed files](#changed-files), and `--fastcgi`, see
[Behind a web server](#behind-a-web-server).

Grants add up. `--box DIR` or `PHOX_BOX=DIR` uses the parts of another box, say one with PHP 7.4,
see [The parts](#the-parts).

## How it works

1. phox joins the parts of the box, starts PHP once and lets it answer the `--warmup` requests,
   so that opcache is full.
2. It freezes PHP's whole memory at that point and compiles it into a new module.
3. Every request gets a copy-on-write clone of that memory, and the clone is thrown away.

So a request cannot leave anything behind for the next one, and a crash ends one request only.
Grants for the network and the environment apply to requests, not to the warm-up. Those
secrets never get into the snapshot. Databases do work during the warm-up, so what it reads
can stay in the snapshot. Only warm up with pages that anyone may see.

- `src/policy.rs`: the grants. A name is only sent to a DNS server if it was granted.
- `src/net.rs`: the connections. `src/tls.rs`: encryption and certificates. `src/http.rs`: reads
  the requests to a site, and refuses what two servers could understand differently.
- `src/web.rs`: HTTP, and which file answers a URL. `src/fastcgi.rs`: the same job for a web server.
- `src/rules.rs`: asks your rules. `rules/` is the box they run in.
- `src/parts.rs`: joins the parts of the box.
- `src/changes.rs`: notices changed PHP files, and decides when to take a new snapshot.
- `src/sandbox.rs`: the engine, the snapshot, the clones and the limits.
- `src/database.rs`: the database grants and the connections that outlive a request.
  `src/mysql.rs`: the client side of MySQL's protocol. Neither has any `unsafe`.
- `wit/phox.wit`: the interface to PHP. `wit/tls/tls.wit`: the one to curl. The other side of both,
  and the changes to PHP itself, are in [components][components].
- `vendor/wasmtime-wizer/`: Wizer 52.0.1, which takes the snapshot, with one line changed. It
  cannot snapshot a box made of parts otherwise ([#15831][15831]).

## Behind a web server

With `--fastcgi`, phox takes the place of PHP-FPM behind Caddy or nginx:

```sh
target/release/phox serve --app examples/site --warmup / --fastcgi --listen 127.0.0.1:9000
```

```caddyfile
example.com {
	root * /srv/site/public
	php_fastcgi 127.0.0.1:9000
	file_server
}
```

- phox only runs `.php` files in its own document root. The web server may see that directory at
  another path, such as in a container.
- PHP's settings come from `--ini`. phox ignores `PHP_VALUE` and `PHP_ADMIN_VALUE`.
- FastCGI has no passwords. Whoever can connect can start every PHP file in the document root, and say
  who the visitor is. So listen where only the web server can connect.

## Changed files

PHP files may change while phox runs: you deploy, or a plugin writes its settings as PHP. The
next request already runs the new version. Before each request, phox compares the PHP files in
the snapshot with those on disk, and PHP compiles the changed ones again.

As every request starts from the snapshot, every request compiles the changed files. So phox
takes a new snapshot in the background, with the same warm-up:

- once the files have stayed the same for 60 seconds (`--refresh-after`, 0 turns it off),
- or after ten times as long, if they never stop changing,
- but it spends no more than 1% of the time on it.

Requests use the old snapshot until the new one is there. If the warm-up fails, say after a
broken deploy, the old one stays, and phox tries again later.

## The parts

PHP, curl and the C library are files of their own in `.build/box`, and phox joins them when it
starts. So each can be replaced alone. They come from [components][components], and `./box.sh` gets
the latest release.

- The same PHP file passed the same tests with curl 8.20.0 and 8.24.0. PHP 8.4 and 8.5 accept
  any curl from 7.61.0 on, 8.0 to 8.3 from 7.29.0.
- All parts must come from the same version of wasi-sdk. phox compares what the compiler wrote
  into each file, and refuses to start if they differ.
- The parts share one memory. This keeps updates apart, not bugs: a hole in curl is a hole in
  the whole box, though not in what surrounds it.

## curl

It is the real libcurl with PHP's own extension, so options behave as documented. It gets no
further than `--allow-net` and `--allow-read` let it, whatever the protocol.

**phox does the TLS**, with [rustls](https://github.com/rustls/rustls). curl sends plain text, and
phox encrypts it on its way out of the box (`curl/glue/phox.c` in [components][components]). So:

- phox checks certificates. `CURLOPT_SSL_VERIFYPEER => false` is an error and not a hole, unless
  the operator agrees with `--allow-insecure-tls`.
- The session's keys never enter the box.
- A certificate that an app brings works (`CURLOPT_CAINFO`), and so do client certificates,
  pinned keys, ciphers, curves and lists of revoked certificates. Without `CURLOPT_CAINFO` the
  system's authorities count, or the file in `SSL_CERT_FILE`.

**With a grant for a site**, phox reads each request before it is encrypted, and only lets through
what goes to that site. Many sites can share one address, for example at Cloudflare. With
`--allow-net example.com:443` PHP could reach all of them, with `--allow-net https://example.com`
only the one. A `*` never covers private addresses such as `127.0.0.1`, as anyone can have a DNS
name that points there.

If phox refuses a request, its log says why, and for HTTPS `curl_error()` does too.

HTTP/2, compression, Unix sockets and `CURLOPT_TIMEOUT` for name lookups are missing. So are TLS
1.0 and 1.1, client certificates in PKCS#12, HTTPS proxies, and WebSockets with a grant for a site.

PHP 8.5.14's own tests for curl: 162 pass in native PHP without TLS and 151 in phox. The others
need something that the box lacks (processes, `/dev/null`, the constant `STDOUT`, Unix sockets),
or expect lines on stderr in another order.

## Rules

Grants are a list. Rules are code, in the style of [polkit][polkit]:

```js
phox.addRule((action, subject) => {
    if (action.id === "net.connect") return phox.Result.YES;
    if (action.method === "GET" && action.path.startsWith("/v1/")) return phox.Result.YES;
});
```

```sh
target/release/phox serve --app examples/site --allow-net https://api.example.com --rules rules.js
```

The first rule that returns `YES` or `NO` decides. If none does, or one fails, or it takes more than
250 ms, the answer is no. Rules cannot allow what was not granted. `phox.log()` writes to phox's log.
[examples/rules.js](examples/rules.js) has more.

| `action.id` | asked | has |
|---|---|---|
| `net.connect` | before PHP connects, and before the name is looked up if the grant has a port or is a site | `host`, `port` |
| `http.request` | for each request to a granted site | `method`, `url`, `scheme`, `host`, `port`, `path`, `query`, `headers` |

`subject` is the request that PHP works on: `script`, `uri`, `method` and `address`.

- **Only grants for sites have `http.request`.** With `--allow-net HOST` phox does not know what is
  said, so rules only see the connection.
- Names of `headers` are in lower case. `path` is as PHP sent it, which can be `/%61dmin` for
  `/admin`. So let rules allow what is good instead of forbidding what is bad. phox itself refuses
  paths with `.` or `..` in them, encoded or not.
- Databases have grants of their own, and rules are not asked about them.
- Rules are read when phox starts.

What rules look at was written by the box, so they do not run in phox itself. They run in
[Boa](https://github.com/boa-dev/boa), a JavaScript engine in Rust, compiled to WebAssembly: a
second box, which gets nothing but the question, the time and random numbers. Each decision starts
with a fresh copy of it, so variables do not last.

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

## What is missing

- **Fast resets are off on Linux 7.3 and later.** Wasmtime asks the kernel which pages an
  instance wrote. Newer kernels answer "none", and then memory would leak from one request to
  the next ([#15395][15395], open as of 2027-01-01). phox tests this when it starts and falls
  back to the slow way. The fix discussed there is to drop `Categories::WRITTEN` from the
  filter in `reset_with_pagemap`.
- **Extensions.** There is ctype, fileinfo, filter, json, mbstring, opcache, pcre, random,
  session, spl, tokenizer, curl and PDO for MySQL. There is no mysqli, other database, openssl,
  zlib, dom, gd or intl.

[BACKLOG.md](BACKLOG.md) has ideas for what comes next.

[15395]: https://github.com/bytecodealliance/wasmtime/issues/15395
[components]: https://github.com/Phox-PHP/components
[polkit]: https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html
[15831]: https://github.com/bytecodealliance/wasmtime/issues/15831
