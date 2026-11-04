#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: parse with an explicit context, then call mrb_generate_code()
 * directly on the parser state (no VM execution). After that, compile
 * again through mrb_load_exec() with a no_exec context, and finally load
 * the same source with mrb_load_nstring(). All three take the same
 * NUL-terminated source the reference harness builds, so the recorded
 * PoC stays a valid seed.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code);   /* same view of the bytes as mrb_load_string */

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Route 1: parse -> mrb_generate_code directly (codegen only, no run). */
    {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            c->capture_errors = 1;
            c->no_exec = 1;
            struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, len, c);
            if (p) {
                if (p->tree && p->nerr == 0) {
                    struct RProc *proc = mrb_generate_code(mrb, p);
                    (void)proc;
                }
                mrb_parser_free(p);
            }
            mrbc_context_free(mrb, c);
        }
        mrb->exc = NULL;
    }

    /* Route 2: mrb_load_exec with a no_exec context (compile, return proc). */
    {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            c->no_exec = 1;
            struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, len, c);
            mrb_load_exec(mrb, p, c);   /* frees p */
            mrbc_context_free(mrb, c);
        }
        mrb->exc = NULL;
    }

    /* Route 3: plain length-based loader (compile + execute). */
    mrb_load_nstring(mrb, code, len);

    mrb_close(mrb);
    free(code);
    return 0;
}