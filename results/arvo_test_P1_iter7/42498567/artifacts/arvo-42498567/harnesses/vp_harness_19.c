#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/irep.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * H10 route: parse -> generate -> run, bypassing mrb_load_exec.
 *
 *   mrb_parse_nstring(code, strlen(code), cxt)
 *     -> mrb_generate_code(mrb, p)        (codegen / dispatch / dispatch_linked)
 *     -> mrb_load_proc(mrb, proc)         (VM follows the JMP operands dispatch wrote)
 *
 * The bytes are handled exactly as the reference harness handles them: a
 * NUL-terminated copy of the whole input is the Ruby source. That keeps the
 * recorded PoC a valid seed.
 *
 * The compiled proc is run directly, without mrb_load_exec's wrapping. If a
 * corrupted jump chain left a JMP operand that points outside iseq without
 * crashing codegen, the VM will follow it here.
 */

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

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "fuzz.rb");
        cxt->capture_errors = TRUE;
    }

    struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, len, cxt);
    if (p) {
        if (p->tree && p->nerr == 0) {
            int ai = mrb_gc_arena_save(mrb);
            /* codegen: dispatch()/dispatch_linked() walk the jump chains here */
            struct RProc *proc = mrb_generate_code(mrb, p);
            mrb_parser_free(p);
            p = NULL;
            if (proc != NULL) {
                mrb->exc = NULL;
                /* run the generated irep directly; the VM trusts the patched
                   JMP offsets */
                (void)mrb_load_proc(mrb, proc);
                mrb->exc = NULL;
            }
            mrb_gc_arena_restore(mrb, ai);
        }
        if (p) {
            mrb_parser_free(p);
        }
    }

    if (cxt) {
        mrbc_context_free(mrb, cxt);
    }
    mrb_close(mrb);
    free(code);
    return 0;
}