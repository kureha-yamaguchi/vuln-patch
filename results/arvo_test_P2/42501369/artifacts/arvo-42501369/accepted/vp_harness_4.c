#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* New route into mrb_vm_exec:
 *   - use mrb_load_nstring (the non-_cxt length-taking entry point, which
 *     no accepted harness calls) to drive the PoC bytes through
 *     mrb_load_exec -> mrb_top_run -> mrb_vm_run -> mrb_vm_exec.
 *   - additionally drive the SAME bytes through an mrbc_context configured
 *     path, re-entering the VM a second time on the same mrb_state so the
 *     return-block / CHECKPOINT path runs with accumulated callinfo depth.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /* Route 1: mrb_load_nstring (length-based, non-_cxt public entry point). */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_nstring(mrb, code, size);
            mrb_close(mrb);
        }
    }

    /* Route 2: configured context, parse to proc then execute via the same
     * public loader so the VM is entered through mrb_load_exec again, this
     * time with a context that keeps local-variable state (keep_lv) which
     * shapes how the callinfo/stack return path is taken on exit. */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *cxt = mrbc_context_new(mrb);
            if (cxt) {
                cxt->capture_errors = TRUE;
                mrb_load_nstring_cxt(mrb, code, size, cxt);

                /* Re-enter the VM a second time on the same state so that the
                 * return-from-top-level path (CHECKPOINT_MAIN / the patched
                 * ci->stack[0] = v store) runs with a non-pristine context. */
                mrb_load_nstring_cxt(mrb, code, size, cxt);

                mrbc_context_free(mrb, cxt);
            }
            mrb_close(mrb);
        }
    }

    free(code);
    return 0;
}