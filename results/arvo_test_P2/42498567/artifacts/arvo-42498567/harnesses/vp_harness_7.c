#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: build the parser by hand (mrb_parser_new / mrb_parser_set_filename /
 * mrb_parser_parse) under an explicit compile context
 * (capture_errors + no_exec). The parsed tree is then handed to
 * mrb_load_exec, which runs codegen (genjmp2 / dispatch / dispatch_linked)
 * without going through mrb_load_string / mrb_parse_nstring.
 *
 * The fuzz bytes are used verbatim as Ruby source, exactly as in the
 * reference harness, so the recorded PoC stays a valid seed.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code);

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    mrbc_context *ctx = mrbc_context_new(mrb);
    if (ctx) {
        ctx->capture_errors = TRUE;
        ctx->no_exec = TRUE;   /* compile only: stress codegen, skip the VM */
        mrbc_filename(mrb, ctx, "fuzz.rb");
    }

    parser_state *p = mrb_parser_new(mrb);
    if (p) {
        p->s = code;
        p->send = code + len;
        mrb_parser_set_filename(p, "fuzz.rb");
        mrb_parser_parse(p, ctx);
        /* mrb_load_exec generates code from the parsed tree and frees p. */
        mrb_load_exec(mrb, p, ctx);
        mrb->exc = NULL;
    }

    /* Second pass on the same state: parse via the context-aware API and
       generate code directly, exercising codegen with a fresh scope. */
    {
        parser_state *p2 = mrb_parse_nstring(mrb, code, len, ctx);
        if (p2) {
            if (p2->tree && p2->nerr == 0) {
                mrb_generate_code(mrb, p2);
            }
            mrb_parser_free(p2);
        }
        mrb->exc = NULL;
    }

    if (ctx) mrbc_context_free(mrb, ctx);
    mrb_close(mrb);
    free(code);
    return 0;
}