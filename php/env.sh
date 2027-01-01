# Shared toolchain settings for building PHP to wasm32-wasip2.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/.build"
PHP_VERSION=8.5.14
PHP_SHA256=1aa2b57cb65747377cb76c54c21780b6fb5b1906af431f8e2812e5ab3435e17e
WASI_SDK_VERSION=35
WASI_SDK_SHA256=92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72
CURL_VERSION=8.24.0
CURL_SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
WIT_BINDGEN_VERSION=0.64.1
WIT_BINDGEN_SHA256=89a947e25c2d5916e58c5d26a9e5c1e075844c5002644b1c37cf81be62a2558f
SDK="$BUILD/wasi-sdk-$WASI_SDK_VERSION.0-x86_64-linux"
PHP_SRC="$BUILD/php-$PHP_VERSION"
PHP_OBJ="$BUILD/php-build"
CURL_SRC="$BUILD/curl-$CURL_VERSION"
BOX="$BUILD/box" # the parts that phox joins

export CC="$SDK/bin/clang --target=wasm32-wasip2"
export CXX="$SDK/bin/clang++ --target=wasm32-wasip2"
export AR="$SDK/bin/llvm-ar" RANLIB="$SDK/bin/llvm-ranlib" NM="$SDK/bin/llvm-nm"
# setjmp/longjmp (PHP's fatal-error path) as standard wasm exceptions.
SJLJ="-mllvm -wasm-enable-sjlj -mllvm -wasm-use-legacy-eh=false"
EMU="-D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_PROCESS_CLOCKS -D_WASI_EMULATED_MMAN -D_WASI_EMULATED_GETPID"
EMU="$EMU -I$ROOT/php/compat/include"
export CFLAGS="${OPT:--O2} -fPIC $EMU $SJLJ"
export LDFLAGS="-lsetjmp -lwasi-emulated-signal -lwasi-emulated-process-clocks -lwasi-emulated-mman -lwasi-emulated-getpid"
