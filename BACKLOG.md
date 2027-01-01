# Backlog

Ideas that are not built yet.

## A URL should not start a PHP file that PHP can write

Most webshells arrive as an upload: `uploads/x.php` is written, then started by its URL. phox
allows that today, if `uploads/` has `--allow-write`.

"Writable files never run" would be too strict, as WordPress plugins depend on them. What
matters is how the file is run:

| Plugin | What it writes | How it is used |
|---|---|---|
| WP Super Cache 3.1.7 | its settings, `wp-cache-config.php` | included |
| WP Super Cache, W3 Total Cache 2.11.1 | data in `.php` files that begin with `die()` or `exit` | read |
| Autoptimize 3.1.18, with "static files" off | CSS and JS wrapped in PHP | **started by URL** |
| a webshell | `uploads/x.php` | **started by URL** |

So: a URL cannot start a PHP file in a directory that PHP may write, unless another grant says
so, perhaps `--allow-run DIR`. Including such files still works. `route()` in `src/web.rs`
picks the file before PHP runs, so nothing in the box can get around it. It must answer 404 and
not send the source instead.

It does not help against someone who can overwrite a file that the app includes. So grants
should be narrow, `uploads/` and `cache/` instead of `wp-content/`. Installing and updating
plugins from the admin page needs more than that, and there is no answer to that yet.

## Changed files

- **PHP files that are new** since the warm-up are compiled for each request, and a new snapshot
  only has them if a `--warmup` page uses them. The warm-up could follow what visitors ask for.
- **A file that a request writes and then includes** still runs as it is in the snapshot, as phox only
  looks for changes before a request. So after a change to a Blade view in Laravel, the first visitor
  gets the old page. PHP would have to forget a compiled file when it writes, renames or deletes it.
- **Deploys that switch a symbolic link** are not noticed, as the old files stay as they are.
- **Large sites.** Each request looks at every file in the snapshot. inotify
  would tell phox instead, though not on every file system.
- **Cheaper snapshots.** The compiler starts from scratch each time, though only the data is
  new and the code is the same. Wasmtime can cache compiled functions.

## Files

- **Paths with `..` in them** that lead from a readable directory into a writable one below it, such as
  `app/public/../storage/x`. `fopen()` can write there, but `touch()`, `mkdir()`, `rename()` and
  `unlink()` cannot. libc picks the grant before it resolves the `..`.
- **`flock()` and `chmod()`** always fail. Laravel's file storage uses both, unless told otherwise.

## Sizes over 4 GB

PHP's integers have 64 bits in a box, but its sizes have 32, and PHP converts between the two without a
check, as they are equally wide elsewhere. So `substr('abc', 0, 4294967297)` is `'a'`, and
`new SplFixedArray(4294967297)` lets a script write outside that array, though never outside the box.
PHP has about 160 such places. They belong into a patch in Phox-PHP/components, or the box needs
memory with 64-bit addresses.

## Network

- **IPv6 for PHP's own streams**, such as `fsockopen()`. curl has it.
- **`stream_select()` with a timeout of 0** says once too often that a socket has data, just after all of
  it was read. `while (stream_select(...)) fread(...)` then waits for more. And it says that a file has
  none. Both come from how the host tells that something is ready.
- **TLS for PHP's own streams** (`https://` and `ssl://`, so `file_get_contents()` and mail) and for
  database connections. `src/tls.rs` could serve both.
- **HTTP/2** for curl. With a grant for a site, `src/http.rs` would have to read it too.
- **WebSockets** to a granted site. After the `Upgrade`, phox could let everything through, if a
  grant or a rule says so.
- **Limits** on how many connections a request may open, and how many bytes it may send.
- Less common options of curl: client certificates in PKCS#12, HTTPS proxies, `CURLOPT_ISSUERCERT`.

## Rules

- Actions for more than the network: databases, writing files, sending mail.
- Read the file again when it changes.
- A dry run that logs what rules would refuse, to write them for an existing site.

## Speed

- Cloning a box made of parts takes longer than cloning one in a single file. Most likely that is
  the table of function pointers, which Wasmtime has to fill in each time.
