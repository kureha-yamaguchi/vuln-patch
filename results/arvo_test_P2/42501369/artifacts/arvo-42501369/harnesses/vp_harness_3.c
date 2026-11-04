#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <mruby/irep.h>

/*
 * Sibling-route harness for the mrb_vm_exec call-info / register
 * restore bug touched by the fix at CHECKPOINT_MAIN (OP_RETURN path).
 *
 * New route vs. the accepted harness:
 *   - compiles source with c->no_exec = TRUE so mrb_load_exec returns a
 *     struct RProc* WITHOUT running the VM (this takes the
 *     `if (c->no_exec) return mrb_obj_value(proc);` branch in mrb_load_exec),
 *   - then drives that proc into the VM directly through mrb_top_run()
 *     -- a public entry point that NO accepted harness calls -- which
 *     reaches mrb_vm_run -> mrb_vm_exec along a different entry path than
 *     the plain mrb_load_string route.
 *
 * This exercises the same touched region (CHECKPOINT_MAIN / OP_RETURN
 * stack restore) via mrb_top_run, a route left uncovered today.
 */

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

    mrbc_context *c = mrbc_context_new(mrb);
    if (!c) {
        mrb_close(mrb);
        free(code);
        return 0;
    }

    /* Parse+generate code but DO NOT execute during load.
       This returns the RProc wrapped as an mrb_value. */
    c->no_exec = TRUE;

    mrb_value compiled = mrb_load_nstring_cxt(mrb, code, size, c);

    /* If compilation succeeded without exception and produced a proc,
       drive it into the VM via the public mrb_top_run entry point.
       This is the sibling route into mrb_vm_run -> mrb_vm_exec that
       no accepted harness exercises. */
    if (!mrb->exc && mrb_type(compiled) == MRB_TT_PROC) {
        struct RProc *proc = mrb_proc_ptr(compiled);
        if (proc && !MRB_PROC_CFUNC_P(proc)) {
            mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
        }
    }

    mrbc_context_free(mrb, c);
    mrb_close(mrb);
    free(code);
    return 0;
}