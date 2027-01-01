#!/usr/bin/env bash
# Configure PHP for wasm32-wasip2.
set -euo pipefail
source "$(dirname "$0")/env.sh"
mkdir -p "$PHP_OBJ" && cd "$PHP_OBJ"
# Answers configure cannot find out while cross-compiling:
export php_cv_shm_mmap_anon=yes      # opcache's "shared" memory is a plain allocation here
export ac_cv_header_ucontext_h=yes   # php/compat/include/ucontext.h, see there
export PKG_CONFIG_LIBDIR="$BUILD/curl/lib/pkgconfig" PKG_CONFIG_PATH=
"$PHP_SRC/configure" --host=wasm32-wasi --build=x86_64-pc-linux-gnu \
  --disable-all --enable-embed=static --disable-cgi --disable-cli --disable-phpdbg \
  --enable-ctype --enable-filter --enable-tokenizer --enable-session --enable-fileinfo --enable-pdo --with-curl \
  --enable-mbstring --disable-mbregex \
  --disable-fiber-asm --disable-zend-signals --without-pcre-jit --disable-opcache-jit \
  --disable-shared --enable-static --without-valgrind --disable-gcc-global-regs \
  --with-config-file-path=/etc/phox "$@"
