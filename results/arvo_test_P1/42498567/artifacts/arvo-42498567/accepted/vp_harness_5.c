#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * New route into codegen/dispatch: instead of mrb_load_string, build an
 * explicit compile context (mrbc_context_new), parse with mrb_parse_nstring
 * and drive mrb_generate_code directly (twice on the same parsed tree, a
 * re-entrant codegen use). Afterwards the reference path (mrb_load_string)
 * is exercised with the same bytes.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code); /* same effective bytes as mrb_load_string */

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* 1) explicit context + parser + direct code generation */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->capture_errors = TRUE;
        cxt->no_exec = TRUE;
        mrbc_filename(mrb, cxt, "fuzz.rb");

        struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, len, cxt);
        if (p) {
            if (p->tree && p->nerr == 0) {
                int ai = mrb_gc_arena_save(mrb);
                struct RProc *proc1 = mrb_generate_code(mrb, p);
                mrb->exc = NULL;
                /* second generation from the same tree: codegen must be
                   deterministic in its success/failure */
                struct RProc *proc2 = mrb_generate_code(mrb, p);
                mrb->exc = NULL;
                if ((proc1 == NULL) != (proc2 == NULL)) {
                    fprintf(stderr,
                            "[oracle:codegen-determinism] first=%p second=%p\n",
                            (void *)proc1, (void *)proc2);
                    abort();
                }
                mrb_gc_arena_restore(mrb, ai);
            }
            mrb_parser_free(p);
        }
        mrbc_context_free(mrb, cxt);
    }
    mrb->exc = NULL;

    /* 2) anchored reference path */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}