#!/usr/bin/env bash
# Link PHP and the phox SAPI into .build/box/libphp.so, and put the C library next to it.
set -euo pipefail
source "$(dirname "$0")/env.sh"
WIT_BINDGEN="$BUILD/tools/wit-bindgen/wit-bindgen"
"$WIT_BINDGEN" c --out-dir "$BUILD/bindings" "$ROOT/wit" >/dev/null
"$WIT_BINDGEN" c --out-dir "$BUILD/bindings" "$ROOT/php/wit" >/dev/null
S="$PHP_SRC" O="$PHP_OBJ"
INC="-I$BUILD -I$O -I$O/main -I$O/Zend -I$O/TSRM -I$S -I$S/main -I$S/Zend -I$S/TSRM -I$S/sapi/embed"
mkdir -p "$BOX"
$CC $CFLAGS -D_GNU_SOURCE $INC -Wall -Wno-unused-parameter -Wno-unused-command-line-argument \
  -include "$ROOT/php/compat/phox_compat.h" -shared -Wl,--experimental-pic -Wl,--gc-sections \
  "$ROOT/php/phox_sapi.c" "$ROOT/php/pdo_mysql.c" "$S/ext/pdo_mysql/mysql_sql_parser.c" \
  "$ROOT/php/compat/phox_compat.c" "$BUILD/bindings"/{php,resume}.c "$BUILD/bindings"/{php,resume}_component_type.o \
  "$O/libs/libphp.a" "$BOX/libcurl.so" $LDFLAGS -ldl -lm -Wl,--error-limit=0 -o "$BOX/libphp.so" "$@"
LIBC="$SDK/share/wasi-sysroot/lib/wasm32-wasip2"
cp "$LIBC"/{libc,libdl,libsetjmp}.so "$LIBC"/libwasi-emulated-{signal,process-clocks,mman,getpid}.so "$BOX"
ls -la "$BOX"
