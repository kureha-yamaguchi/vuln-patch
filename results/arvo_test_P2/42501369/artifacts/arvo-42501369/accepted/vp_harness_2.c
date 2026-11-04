#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <mruby/value.h>

/* mrb_top_run is a public VM entry point used by mrb_load_exec;
   declare it since it may not be in the included headers. */
MRB_API mrb_value mrb_top_run(mrb_state *mrb, const struct RProc *proc,
                              mrb_value self, mrb_int stack_keep);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Route 1: parse with no_exec so mrb_load_exec returns an RProc object
       rather than running it.  This reaches mrb_generate_code and leaves us
       a proc that we then drive into the VM ourselves through a different
       entry point than the generic mrb_load_string harness. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->no_exec = TRUE;
        cxt->capture_errors = TRUE;

        mrb_value procv = mrb_load_nstring_cxt(mrb, code, size, cxt);

        /* If parsing/codegen succeeded, procv wraps an RProc. */
        if (!mrb_nil_p(procv) && !mrb_undef_p(procv) &&
            mrb_type(procv) == MRB_TT_PROC) {
            struct RProc *proc = mrb_proc_ptr(procv);
            if (proc && !MRB_PROC_CFUNC_P(proc)) {
                /* Drive the parsed proc directly into the VM via mrb_top_run,
                   re-entering mrb_vm_run -> mrb_vm_exec and the touched
                   CHECKPOINT/return region through a path the generic
                   mrb_load_string harness does not take. */
                mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
            }
        }

        mrbc_context_free(mrb, cxt);
    }

    /* Clear any pending exception from the first route before reusing mrb. */
    mrb->exc = NULL;

    mrb_close(mrb);
    free(code);
    return 0;
}