#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: explicit parse (mrb_parse_nstring with an mrbc_context created via
 * mrbc_context_new) followed by direct code generation (mrb_generate_code)
 * on the parsed tree, twice, instead of the mrb_load_string one-shot path.
 * The bytes are mapped exactly like the reference harness: a NUL-terminated
 * copy whose effective length is strlen().
 */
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

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->capture_errors = TRUE;
        cxt->no_exec = TRUE;
    }

    int ai = mrb_gc_arena_save(mrb);
    struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, len, cxt);
    if (p) {
        if (p->tree && p->nerr == 0) {
            /* First code generation from the parse tree: reaches codegen ->
               genjmp2 / dispatch / dispatch_linked. */
            struct RProc *proc1 = mrb_generate_code(mrb, p);
            int ok1 = (proc1 != NULL);
            mrb->exc = NULL;

            /* Second generation from the identical, unmodified tree: a
               correct compiler is deterministic about success/failure. */
            struct RProc *proc2 = mrb_generate_code(mrb, p);
            int ok2 = (proc2 != NULL);
            mrb->exc = NULL;

            if (ok1 != ok2) {
                fprintf(stderr,
                        "[oracle:codegen-determinism] first=%d second=%d\n",
                        ok1, ok2);
                abort();
            }
        }
        mrb_parser_free(p);
    }
    mrb_gc_arena_restore(mrb, ai);

    if (cxt) mrbc_context_free(mrb, cxt);
    mrb_close(mrb);
    free(code);
    return 0;
}