#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code); /* same view of the bytes as mrb_load_string */

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Route 1: explicit parser object, no_optimize option set (disables the
     * peephole branch inside genjmp2), compile only, no exec. */
    {
        mrbc_context *ctx = mrbc_context_new(mrb);
        if (ctx) {
            ctx->no_optimize = TRUE;
            ctx->no_exec = TRUE;
            ctx->capture_errors = TRUE;
            mrbc_filename(mrb, ctx, "fuzz_noopt.rb");

            struct mrb_parser_state *p = mrb_parser_new(mrb);
            if (p) {
                p->s = code;
                p->send = code + len;
                mrb_parser_set_filename(p, "fuzz_noopt.rb");
                mrb_parser_parse(p, ctx);
                /* mrb_load_exec frees the parser */
                mrb_load_exec(mrb, p, ctx);
            }
            mrb->exc = NULL;
            mrbc_context_free(mrb, ctx);
        }
    }

    /* Route 2: parse via mrb_parse_nstring with default (optimizing) context,
     * then generate code directly without executing it. */
    {
        int ai = mrb_gc_arena_save(mrb);
        mrbc_context *ctx = mrbc_context_new(mrb);
        if (ctx) {
            ctx->capture_errors = TRUE;
            struct mrb_parser_state *p2 = mrb_parse_nstring(mrb, code, len, ctx);
            if (p2) {
                if (p2->tree && p2->nerr == 0) {
                    mrb_generate_code(mrb, p2);
                }
                mrb_parser_free(p2);
            }
            mrb->exc = NULL;
            mrbc_context_free(mrb, ctx);
        }
        mrb_gc_arena_restore(mrb, ai);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}