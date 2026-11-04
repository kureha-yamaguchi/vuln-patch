#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: Kernel#eval (mruby-eval gem) -> create_proc_from_string ->
 * mrb_generate_code -> codegen -> ... -> dispatch / genjmp2.
 * Eval compiles the source as a nested scope with a binding, which is a
 * different entry into the code generator than mrb_load_string. After that
 * the harness makes the reference harness's mrb_load_string call on the
 * same bytes.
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

    /* New route: compile (and run) the same bytes through Kernel#eval. */
    {
        int ai = mrb_gc_arena_save(mrb);
        mrb_value src = mrb_str_new(mrb, code, strlen(code));
        mrb_funcall(mrb, mrb_top_self(mrb), "eval", 1, src);
        mrb->exc = NULL;
        mrb_gc_arena_restore(mrb, ai);
    }

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}