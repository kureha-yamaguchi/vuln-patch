#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* H6-adjacent / new route:
 * Drive the recorded PoC bytes (verbatim, no length prefix, no re-encoding)
 * into the region through the FILE*-based public entry point
 * mrb_load_detect_file_cxt(), which no accepted harness has called.
 * It detects source-vs-binary and runs mrb_load_exec -> mrb_top_run ->
 * mrb_vm_run -> mrb_vm_exec, the same codegen/VM path that produces the
 * bad irep, but reached along a file-loading route the fix did not harden.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* Wrap the fuzz bytes verbatim as a readable in-memory stream.
     * fmemopen gives the parser the full buffer including embedded NULs,
     * exactly like mrb_load_nstring would, but via the FILE* detect path. */
    FILE *f = fmemopen((void *)data, size, "rb");
    if (f) {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            /* detect_file inspects the magic to pick source vs RITE binary,
             * then dispatches into mrb_load_exec for either dialect. */
            mrb_load_detect_file_cxt(mrb, f, c);
            mrbc_context_free(mrb, c);
        }
        fclose(f);
    }

    mrb_close(mrb);
    return 0;
}