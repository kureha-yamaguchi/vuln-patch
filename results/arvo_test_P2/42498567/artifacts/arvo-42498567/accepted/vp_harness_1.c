#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code);

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* 1) Anchor: identical mapping to the reference harness
     *    (parse -> codegen -> execute). */
    mrb_load_string(mrb, code);

    /* 2) Explore: drive the SAME parsed source through the compiler-only
     *    path with a dedicated mrbc_context that enables code dumping and
     *    suppresses execution. This re-runs mrb_generate_code -> codegen ->
     *    dispatch / genjmp2 along a context-configured path the generic
     *    harness never takes, and mrb_codedump_all walks the generated
     *    iseq (including jump targets written by dispatch) independently. */
    {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            mrbc_filename(mrb, c, "fuzz_explore.rb");
            c->no_exec = TRUE;      /* stop after codegen, exercise compiler */
            c->dump_result = TRUE;  /* force codedump of generated iseq */
            c->capture_errors = TRUE;

            /* Use the length-aware variant with the exact same bytes. */
            mrb_load_nstring_cxt(mrb, code, len, c);

            mrbc_context_free(mrb, c);
        }
    }

    /* 3) Explore: re-entrant compilation of the same source on a fresh
     *    context with execution enabled but errors captured, so that
     *    repeated codegen over an already-populated state exercises the
     *    jump-dispatch region again under different scope/label state. */
    {
        mrbc_context *c2 = mrbc_context_new(mrb);
        if (c2) {
            mrbc_filename(mrb, c2, "fuzz_rerun.rb");
            c2->capture_errors = TRUE;
            mrb_load_nstring_cxt(mrb, code, len, c2);
            mrbc_context_free(mrb, c2);
        }
    }

    mrb_close(mrb);
    free(code);
    return 0;
}