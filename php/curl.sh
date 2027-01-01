#!/usr/bin/env bash
# Build curl for the box, .build/box/libcurl.so. To update curl, change its version in env.sh,
# then run fetch.sh and this. PHP stays as it is.
set -euo pipefail
source "$(dirname "$0")/env.sh"
OUT="$BUILD/curl-build"
rm -rf "$OUT" && mkdir -p "$OUT/parts" "$BOX" && cd "$OUT"
export CFLAGS="$CFLAGS -fvisibility=default" # PHP has to see its functions
# phox does TLS, and php/curl/phox.c lets curl ask for it. It goes where curl has its backend for
# rustls. configure would look for that library, so it is told that there is no TLS at all.
"$BUILD/tools/wit-bindgen/wit-bindgen" c --out-dir "$BUILD/bindings" "$ROOT/php/curl/tls.wit" >/dev/null
cp "$ROOT/php/curl/phox.c" "$CURL_SRC/lib/vtls/rustls.c"
export CPPFLAGS="-DUSE_RUSTLS -I$BUILD/bindings"
# It also wants hash functions from someone else, such as Nettle.
mkdir -p include/nettle
for header in md5 sha2 version; do echo '#include "phox_hash.h"' > "include/nettle/$header.h"; done
CPPFLAGS="$CPPFLAGS -I$OUT/include -I$ROOT/php/curl -DCURL_HAVE_MD5 -DUSE_GNUTLS_MD5 -DCURL_HAVE_SHA256 -DUSE_GNUTLS_SHA256"
# A box has no threads, pipes or Unix sockets.
"$CURL_SRC/configure" --host=wasm32-wasi --build=x86_64-pc-linux-gnu --prefix="$BUILD/curl" \
  --disable-shared --enable-static --disable-symbol-hiding --without-ssl \
  --disable-threaded-resolver --disable-socketpair --disable-unix-sockets --disable-ldap \
  --without-libpsl --without-brotli --without-zstd --without-zlib --without-nghttp2 --without-libidn2 \
  --disable-manual --disable-docs
make -j"$(nproc)" -C lib
$CC $CFLAGS -c "$BUILD/bindings/tls.c" -o parts/phox_tls.o
$CC $CFLAGS -c "$ROOT/php/curl/phox_hash.c" -o parts/phox_hash.o
cp "$BUILD/bindings/tls_component_type.o" parts/
"$AR" r lib/.libs/libcurl.a parts/*.o
# PHP is compiled against these headers, and its configure tries the library.
make -C lib install && make -C include install && make install-pkgconfigDATA
rm parts/* && cd parts && "$AR" x ../lib/.libs/libcurl.a
$CC $CFLAGS -shared -Wl,--experimental-pic -Wl,--no-gc-sections -Wl,--export-dynamic \
  ./*.o $LDFLAGS -Wno-unused-command-line-argument -o "$BOX/libcurl.so"
ls -la "$BOX/libcurl.so"
