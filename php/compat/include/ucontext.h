/* wasm code cannot switch its own stack, so there is no ucontext on WASI.
 * PHP's configure insists on some fiber backend; these declarations satisfy it.
 * php/patches makes Fiber::start() throw before any of this could run. */
#ifndef PHOX_UCONTEXT_H
#define PHOX_UCONTEXT_H
#include <stddef.h>
#include <stdlib.h>
typedef struct { void *ss_sp; size_t ss_size; int ss_flags; } phox_stack_t;
typedef struct ucontext_t { phox_stack_t uc_stack; struct ucontext_t *uc_link; } ucontext_t;
static inline int getcontext(ucontext_t *c) { (void)c; return 0; }
static inline void makecontext(ucontext_t *c, void (*f)(void), int n, ...) { (void)c; (void)f; (void)n; }
static inline int swapcontext(ucontext_t *a, const ucontext_t *b) { (void)a; (void)b; abort(); }
#endif
