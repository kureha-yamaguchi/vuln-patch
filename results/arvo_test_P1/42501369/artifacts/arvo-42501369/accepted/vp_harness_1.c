#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>

/*
 * Root-cause probe for the mrb_vm_exec heap-buffer-overflow. The crash reads
 * past a buffer allocated in sym_intern, i.e. data owned by the symbol table
 * that irep->syms / pool entries point into.
 *
 * Route 1 (anchor): identical bytes->API mapping as the reference harness,
 *   mrb_load_string() on a NUL-terminated copy of the input.
 * Route 2: compile only (no_exec) through an mrbc_context, then run the
 *   resulting proc explicitly via mrb_top_run on a state whose symbol table
 *   was already grown by route 1.
 * Route 3: mirb-style repeated evaluation with a persistent context
 *   (keep_lv becomes TRUE after the first run, so the second run uses a
 *   non-zero stack_keep in mrb_vm_run).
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

    /* Route 1: anchor, exactly as the reference harness. */
    mrb_load_string(mrb, code);
    mrb->exc = NULL;

    int ai = mrb_gc_arena_save(mrb);

    /* Route 2: compile without executing, then run via mrb_top_run. */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        c->no_exec = TRUE;
        mrb_value v = mrb_load_nstring_cxt(mrb, code, len, c);
        if (!mrb->exc && mrb_type(v) == MRB_TT_PROC) {
            struct RProc *proc = (struct RProc *)mrb_ptr(v);
            mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
        }
        mrb->exc = NULL;
        mrbc_context_free(mrb, c);
    }
    mrb_gc_arena_restore(mrb, ai);

    /* Route 3: mirb-like repeated evaluation with a persistent context. */
    c = mrbc_context_new(mrb);
    if (c) {
        mrb_load_nstring_cxt(mrb, code, len, c);   /* sets keep_lv = TRUE */
        mrb->exc = NULL;
        mrb_gc_arena_restore(mrb, ai);
        mrb_load_string_cxt(mrb, code, c);         /* runs with stack_keep */
        mrb->exc = NULL;
        mrb_gc_arena_restore(mrb, ai);
        mrbc_context_free(mrb, c);
    }

    /* Plain nstring entry point (sibling of load_string). */
    mrb_load_nstring(mrb, code, len);
    mrb->exc = NULL;

    mrb_close(mrb);
    free(code);
    return 0;
}