#!/usr/bin/env bash
# Build curl for the box, .build/box/libcurl.so. To update curl, change its version in env.sh,
# then run fetch.sh and this. PHP stays as it is.
set -euo pipefail
source "$(dirname "$0")/env.sh"
OUT="$BUILD/curl-build"
rm -rf "$OUT" && mkdir -p "$OUT/parts" "$BOX" && cd "$OUT"
export CFLAGS="$CFLAGS -fvisibility=default" # PHP has to see its functions
# No TLS yet. A box has no threads, pipes or Unix sockets.
"$CURL_SRC/configure" --host=wasm32-wasi --build=x86_64-pc-linux-gnu --prefix="$BUILD/curl" \
  --disable-shared --enable-static --disable-symbol-hiding --without-ssl \
  --disable-threaded-resolver --disable-socketpair --disable-unix-sockets --disable-ldap \
  --without-libpsl --without-brotli --without-zstd --without-zlib --without-nghttp2 --without-libidn2 \
  --disable-manual --disable-docs
make -j"$(nproc)" -C lib
# PHP is compiled against these headers.
make -C lib install && make -C include install && make install-pkgconfigDATA
cd parts && "$AR" x ../lib/.libs/libcurl.a
$CC $CFLAGS -shared -Wl,--experimental-pic -Wl,--no-gc-sections -Wl,--export-dynamic \
  ./*.o $LDFLAGS -Wno-unused-command-line-argument -o "$BOX/libcurl.so"
ls -la "$BOX/libcurl.so"
