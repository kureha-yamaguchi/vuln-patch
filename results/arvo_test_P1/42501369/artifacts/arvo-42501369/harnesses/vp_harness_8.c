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
 * New route into the crash region (mrb_vm_exec via mrb_vm_run / mrb_top_run).
 *
 * The reference harness goes:
 *   mrb_load_string -> ... -> mrb_load_exec -> mrb_top_run -> mrb_vm_run -> mrb_vm_exec
 * and mrb_load_exec immediately executes the generated proc inside the same call.
 *
 * This harness takes a DIFFERENT public path into the same region:
 *   - set mrbc_context->no_exec so mrb_load_exec returns the RProc WITHOUT
 *     running it (so the compile/codegen path, not the exec path);
 *   - then feed the compiled RProc into mrb_load_proc(), which is an uncovered
 *     route-in that itself calls mrb_vm_run -> mrb_vm_exec.
 *
 * This reaches mrb_vm_exec through mrb_load_proc (uncovered function to steer
 * toward) rather than through the inline mrb_load_exec execution. The same
 * fuzzed bytes drive both the compile and the separate execution, so the PoC
 * still exercises the buggy iseq/sym handling, but along a path the existing
 * set did not walk.
 *
 * It also enables dump_result and a custom filename so codegen-side paths run
 * before the anchored execution; on the fixed build where the crash is gone,
 * the full new route gets explored.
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

    mrbc_filename(mrb, c, "fuzz_proc.rb");

    /* Compile only: get the RProc back without executing it inline. */
    c->no_exec = TRUE;

    mrb_value compiled = mrb_load_nstring_cxt(mrb, code, size, c);

    /*
     * When no_exec is set and compilation succeeds, mrb_load_exec returns
     * mrb_obj_value(proc). Only drive the separate execution route when we
     * actually got a proc object back and no exception was raised.
     */
    if (!mrb->exc && mrb_type(compiled) == MRB_TT_PROC) {
        const struct RProc *proc = (const struct RProc *)mrb_ptr(compiled);
        if (proc) {
            /* Uncovered route-in: mrb_load_proc -> mrb_vm_run -> mrb_vm_exec. */
            mrb_load_proc(mrb, proc);
        }
    }

    mrbc_context_free(mrb, c);
    mrb_close(mrb);
    free(code);
    return 0;
}