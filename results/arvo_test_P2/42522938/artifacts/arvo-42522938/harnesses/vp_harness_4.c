#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/* Route-in: drive the fuzzed bytes through the FILE* parse path
 * (mrb_load_file_cxt / mrb_load_detect_file_cxt) instead of the
 * string path. This reaches the same mrb_load_exec -> mrb_top_run
 * -> mrb_vm_run -> mrb_env_unshare -> ... -> hash/str_hash region
 * via a public entry point no accepted harness uses, exercising
 * the same root cause (env stack unshare + GC free interaction)
 * along a different parser/codegen path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* Write the fuzzed bytes into a temporary file so we can drive
     * the file-based load path, which the string-based harnesses
     * never take. */
    FILE *f = tmpfile();
    if (!f) {
        mrb_close(mrb);
        return 0;
    }
    if (fwrite(data, 1, size, f) != size) {
        fclose(f);
        mrb_close(mrb);
        return 0;
    }
    fflush(f);
    rewind(f);

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        /* vary codegen path: keep local variables alive so the
         * env-stack-keep branch in mrb_vm_run is more likely hit,
         * which is exactly the code mrb_env_unshare feeds. */
        cxt->capture_errors = TRUE;
    }

    /* Primary new route: file-based load. */
    mrb_load_file_cxt(mrb, f, cxt);

    /* Clean up exceptions and force a GC cycle, re-exercising the
     * env unshare / object free interaction that the fix touched. */
    mrb->exc = NULL;
    mrb_full_gc(mrb);

    /* Second route via the same FILE*: the detect-file entry point,
     * which routes through mrb_load_exec again. Re-use the stream. */
    rewind(f);
    mrb->exc = NULL;
    mrb_load_detect_file_cxt(mrb, f, cxt);

    mrb->exc = NULL;
    mrb_full_gc(mrb);

    if (cxt) {
        mrbc_context_free(mrb, cxt);
    }
    fclose(f);
    mrb_close(mrb);
    return 0;
}