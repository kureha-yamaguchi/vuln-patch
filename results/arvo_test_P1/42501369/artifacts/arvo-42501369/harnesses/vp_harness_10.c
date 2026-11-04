#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <mruby.h>
#include <mruby/compile.h>

/* Route into the vulnerable region (mrb_load_exec -> mrb_top_run ->
 * mrb_vm_run -> mrb_vm_exec) through the FILE*-based public entry point
 * mrb_load_detect_file_cxt(), which no accepted harness calls.  The same
 * PoC bytes that trigger the heap-buffer-overflow via mrb_load_string are
 * fed verbatim through a real stdio stream, so the parser consumes them
 * via mrb_load_file_cxt / mrb_load_detect_file_cxt instead of the in-memory
 * string path. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Materialise the fuzz bytes into a real file so the file-based
     * loaders read them exactly as given (no NUL-termination, no
     * re-encoding) -- preserving the PoC's bytes-to-API mapping. */
    FILE *f = tmpfile();
    if (f == NULL) {
        return 0;
    }
    if (fwrite(data, 1, size, f) != size) {
        fclose(f);
        return 0;
    }
    fflush(f);
    rewind(f);

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        fclose(f);
        return 0;
    }

    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        mrbc_filename(mrb, c, "fuzz.rb");
    }

    /* Primary new route: detect-then-load file path. This calls into
     * mrb_load_detect_file_cxt -> mrb_load_file_cxt -> mrb_load_exec ->
     * mrb_top_run -> mrb_vm_run -> mrb_vm_exec, a file-stream entry the
     * existing string-based harnesses never exercise. */
    mrb_load_detect_file_cxt(mrb, f, c);

    if (c) {
        mrbc_context_free(mrb, c);
    }
    mrb_close(mrb);
    fclose(f);

    return 0;
}