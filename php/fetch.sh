#!/usr/bin/env bash
# Fetch the toolchain and php-src into .build, check them, and patch PHP.
set -euo pipefail
source "$(dirname "$0")/env.sh"
mkdir -p "$BUILD" && cd "$BUILD"
get() { # url sha256
  local file="${1##*/}"
  [ -f "$file" ] || curl -sSfLO "$1"
  echo "$2  $file" | sha256sum -c --quiet
}
GH=https://github.com
get "$GH/WebAssembly/wasi-sdk/releases/download/wasi-sdk-$WASI_SDK_VERSION/wasi-sdk-$WASI_SDK_VERSION.0-x86_64-linux.tar.gz" "$WASI_SDK_SHA256"
get "https://www.php.net/distributions/php-$PHP_VERSION.tar.xz" "$PHP_SHA256"
get "https://curl.se/download/curl-$CURL_VERSION.tar.xz" "$CURL_SHA256"
get "$GH/bytecodealliance/wit-bindgen/releases/download/v$WIT_BINDGEN_VERSION/wit-bindgen-$WIT_BINDGEN_VERSION-x86_64-linux.tar.gz" "$WIT_BINDGEN_SHA256"
[ -d "$SDK" ] || tar xzf "wasi-sdk-$WASI_SDK_VERSION.0-x86_64-linux.tar.gz"
[ -d tools/wit-bindgen ] || { mkdir -p tools/wit-bindgen && tar xzf "wit-bindgen-$WIT_BINDGEN_VERSION-x86_64-linux.tar.gz" -C tools/wit-bindgen --strip-components=1; }
[ -d "$PHP_SRC" ] || { tar xJf "php-$PHP_VERSION.tar.xz" && patch -d "$PHP_SRC" -p1 < "$ROOT/php/patches/php-$PHP_VERSION-wasi.patch"; }
[ -d "$CURL_SRC" ] || tar xJf "curl-$CURL_VERSION.tar.xz"
