#!/usr/bin/env bash
# Compile PHP into a static library, libphp.a.
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$PHP_OBJ"
make -j"$(nproc)" "$@" EXTRA_CFLAGS="-include $ROOT/php/compat/phox_compat.h -ferror-limit=0" all
