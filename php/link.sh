#!/usr/bin/env bash
# Link libphp.a and the phox SAPI into one component, .build/php.wasm.
set -euo pipefail
source "$(dirname "$0")/env.sh"
WIT_BINDGEN="$BUILD/tools/wit-bindgen/wit-bindgen"
"$WIT_BINDGEN" c --out-dir "$BUILD/bindings" "$ROOT/wit" >/dev/null
S="$PHP_SRC" O="$PHP_OBJ"
INC="-I$BUILD -I$O -I$O/main -I$O/Zend -I$O/TSRM -I$S -I$S/main -I$S/Zend -I$S/TSRM -I$S/sapi/embed"
# No crt: phox_sapi.c runs the constructors itself, once, before the snapshot.
$CC $CFLAGS -D_GNU_SOURCE $INC -Wall -Wno-unused-parameter -Wno-unused-command-line-argument \
  -include "$ROOT/php/compat/phox_compat.h" -nostartfiles -Wl,--no-entry -Wl,--gc-sections \
  "$ROOT/php/phox_sapi.c" "$ROOT/php/pdo_mysql.c" "$S/ext/pdo_mysql/mysql_sql_parser.c" "$ROOT/php/compat/phox_compat.c" "$BUILD/bindings/php.c" "$BUILD/bindings/php_component_type.o" \
  "$O/libs/libphp.a" $LDFLAGS -ldl -lm -Wl,--error-limit=0 -o "$BUILD/php.wasm" "$@"
ls -la "$BUILD/php.wasm"
