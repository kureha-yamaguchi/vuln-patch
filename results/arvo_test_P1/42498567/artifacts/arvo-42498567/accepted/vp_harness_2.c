#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: drive the bytes through the context-based compile entry point
 * (mrb_load_nstring_cxt with an mrbc_context) in compile-only mode
 * (no_exec), with a filename attached. That is a different entry into
 * mrb_load_exec -> mrb_generate_code -> codegen/dispatch than the plain
 * mrb_load_string path.
 *
 * After that the code is executed with keep_lv. It is then recompiled in
 * the same context, so codegen runs with inherited local variables
 * (scope_new with prior lvs).
 *
 * Oracle: compiling the same source twice on fresh contexts in no_exec
 * mode must agree on success/failure.
 */

static int compile_only(mrb_state *mrb, const char *code, size_t len, const char *fname)
{
    mrbc_context *c = mrbc_context_new(mrb);
    mrb_value v;
    int ok;

    if (!c) return -1;
    mrbc_filename(mrb, c, fname);
    c->no_exec = TRUE;
    v = mrb_load_nstring_cxt(mrb, code, len, c);
    ok = !mrb_undef_p(v);
    mrb->exc = NULL;
    mrbc_context_free(mrb, c);
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *code;
    mrb_state *mrb;
    mrbc_context *c;
    int r1, r2;

    if (size < 1) {
        return 0;
    }
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* 1) compile-only via context entry point (new route into codegen) */
    r1 = compile_only(mrb, code, strlen(code), "fuzz_a.rb");
    r2 = compile_only(mrb, code, strlen(code), "fuzz_b.rb");
    if (r1 >= 0 && r2 >= 0 && r1 != r2) {
        fprintf(stderr, "[oracle:compile-determinism] same source compiled %d then %d\n", r1, r2);
        abort();
    }

    /* 2) execute with a persistent context, then recompile with inherited lvs */
    c = mrbc_context_new(mrb);
    if (c) {
        mrbc_filename(mrb, c, "fuzz_exec.rb");
        mrb_load_nstring_cxt(mrb, code, strlen(code), c);
        mrb->exc = NULL;

        /* keep_lv is now TRUE: codegen sees previously declared locals */
        c->no_exec = TRUE;
        mrb_load_nstring_cxt(mrb, code, strlen(code), c);
        mrb->exc = NULL;

        mrbc_context_free(mrb, c);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}