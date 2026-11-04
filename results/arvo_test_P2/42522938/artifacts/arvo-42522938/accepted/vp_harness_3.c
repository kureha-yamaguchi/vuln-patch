#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* Route-in via mrbc_context configuration (mrbc_context_new, capture_errors,
 * mrb_load_nstring_cxt) + a re-entrant parse driving the same bytes through
 * the compile/VM path twice with a full GC between them. This exercises the
 * env-unshare / write-barrier region along an entry path the stock generic
 * mrb_load_string harness does not take. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* Keep the PoC's bytes-to-API mapping intact: the raw bytes become the
     * script source. Use the length-aware loader so NUL bytes inside the PoC
     * are preserved rather than truncating the program. */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        mrb_close(mrb);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /* First pass: drive the parser/codegen/VM through a configured context,
     * enabling capture_errors so mrb_load_exec takes its error-reporting
     * branch where applicable. This is a distinct route-in into the same
     * compile->mrb_top_run->mrb_vm_run->mrb_env_unshare region. */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        c->capture_errors = TRUE;
        mrb_load_nstring_cxt(mrb, code, size, c);
    }

    /* Clear any pending exception so the second pass starts fresh. */
    mrb->exc = NULL;

    /* Force a full GC between the two parses. On the vulnerable build this is
     * the moment the stale REnv stack would be swept while still referenced,
     * matching the heap-use-after-free root cause the fix addresses. */
    mrb_full_gc(mrb);

    /* Second pass: re-enter the same compile/VM path with the same bytes
     * through a fresh context (no_exec branch exercised when requested).
     * Re-entrant use is exactly the condition that stresses env unsharing. */
    mrbc_context *c2 = mrbc_context_new(mrb);
    if (c2) {
        mrb_load_nstring_cxt(mrb, code, size, c2);
    }

    mrb->exc = NULL;
    mrb_full_gc(mrb);

    if (c)  mrbc_context_free(mrb, c);
    if (c2) mrbc_context_free(mrb, c2);

    free(code);
    mrb_close(mrb);
    return 0;
}