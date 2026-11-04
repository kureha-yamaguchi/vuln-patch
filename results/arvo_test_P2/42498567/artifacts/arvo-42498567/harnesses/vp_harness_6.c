#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: explicit parser/codegen split instead of mrb_load_string.
 *   mrbc_context_new -> mrb_parse_nstring (with capture_errors) ->
 *   mrb_generate_code (compile only, never executed).
 * Then a second fresh parse+codegen of the same bytes. Code generation is
 * deterministic, so both rounds must agree on success/failure (oracle).
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    int results[2] = { -1, -1 };
    for (int round = 0; round < 2; round++) {
        mrbc_context *ctx = mrbc_context_new(mrb);
        if (!ctx) break;
        ctx->capture_errors = TRUE;
        ctx->no_exec = TRUE;
        mrbc_filename(mrb, ctx, round ? "round1.rb" : "round0.rb");

        int ai = mrb_gc_arena_save(mrb);
        struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, size, ctx);
        if (p) {
            if (p->tree && p->nerr == 0) {
                struct RProc *proc = mrb_generate_code(mrb, p);
                results[round] = proc ? 1 : 0;
            }
            else {
                results[round] = 2; /* parse error */
            }
            mrb_parser_free(p);
        }
        mrb_gc_arena_restore(mrb, ai);
        mrb->exc = NULL;
        mrbc_context_free(mrb, ctx);
    }

    if (results[0] >= 0 && results[1] >= 0 && results[0] != results[1]) {
        fprintf(stderr, "[oracle:codegen-determinism] round0=%d round1=%d\n",
                results[0], results[1]);
        abort();
    }

    mrb_close(mrb);
    free(code);
    return 0;
}