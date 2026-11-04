#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <mruby/value.h>

/* mrb_top_run is a public VM entry point not routed through mrb_load_* here.
   Declared in mruby/internal headers; provide the prototype we call. */
MRB_API mrb_value mrb_top_run(mrb_state *mrb, const struct RProc *proc,
                              mrb_value self, mrb_int stack_keep);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Route: compile the SAME bytes to a proc WITHOUT executing (no_exec),
       then drive that proc through mrb_top_run ourselves. This enters the
       crash region (mrb_top_run -> mrb_vm_run -> mrb_vm_exec) via a path the
       generic mrb_load_string harness never takes: the proc is held and run
       explicitly with a chosen stack_keep. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->no_exec = TRUE;
        /* Use first byte to vary stack_keep so the stack-extend / clear math
           in mrb_vm_run is exercised across values. */
        mrb_int keep = (mrb_int)(data[0] & 0x07);

        mrb_value pv = mrb_load_nstring_cxt(mrb, code, size, cxt);

        if (mrb_type(pv) == MRB_TT_PROC) {
            struct RProc *proc = mrb_proc_ptr(pv);
            int ai = mrb_gc_arena_save(mrb);

            /* Anchor: this reaches mrb_vm_exec through mrb_top_run with a
               non-zero stack_keep, a route not covered by prior harnesses. */
            mrb_top_run(mrb, proc, mrb_top_self(mrb), keep);

            mrb_gc_arena_restore(mrb, ai);
            if (mrb->exc) {
                mrb->exc = NULL;
            }
        }

        mrbc_context_free(mrb, cxt);
    }

    /* Also exercise the ordinary immediate-exec path on the same bytes so the
       fuzzer still mutates toward the known crash on the vulnerable build. */
    if (mrb->exc) {
        mrb->exc = NULL;
    }
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}