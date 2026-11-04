#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/irep.h>
#include <mruby/dump.h>
#include <mruby/proc.h>

/*
 * H9: mrb_load_irep_cxt route.
 *
 * Root cause: dispatch() walks a jump-link chain inside codegen's iseq
 * without validating the stored 16-bit link; peephole/constant-folding can
 * leave stale/non-jump positions in the chain, so the walk reads OOB and the
 * bad JMP operands get written into the generated irep.
 *
 * This harness compiles the fuzz source with no_exec (so codegen runs and
 * writes jump offsets but the VM does not run yet), dumps the resulting irep
 * to an in-memory buffer, then reloads it with mrb_load_irep_cxt and runs it.
 * If a corrupted chain left bad JMP operands behind without crashing codegen,
 * executing the reloaded irep follows jumps to out-of-range pcs.
 *
 * Route-in functions not called by prior harnesses: mrbc_context_new,
 * mrb_dump_irep, mrb_load_irep_cxt, mrb_top_run / mrb_top_self.
 */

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

    mrbc_context *c = mrbc_context_new(mrb);
    if (!c) {
        mrb_close(mrb);
        free(code);
        return 0;
    }

    mrbc_filename(mrb, c, "fuzz.rb");
    /* compile only: codegen runs (reaching dispatch/dispatch_linked) but the
       VM does not execute the proc yet. */
    c->no_exec = TRUE;

    mrb_value v = mrb_load_nstring_cxt(mrb, code, size, c);

    /* On no_exec, a successful compile returns the RProc value. */
    if (mrb_type(v) == MRB_TT_PROC && !mrb->exc) {
        struct RProc *proc = mrb_proc_ptr(v);
        if (proc && proc->body.irep) {
            uint8_t *bin = NULL;
            size_t bin_size = 0;

            int rc = mrb_dump_irep(mrb, proc->body.irep,
                                   DUMP_ENDIAN_NAT | DUMP_DEBUG_INFO,
                                   &bin, &bin_size);

            if (rc == MRB_DUMP_OK && bin && bin_size > 0) {
                /* Reload the dumped irep through the parallel entry point and
                   run it. Bad JMP operands written by the corrupted chain
                   walk will now be followed by the VM. */
                mrbc_context *c2 = mrbc_context_new(mrb);
                if (c2) {
                    mrbc_filename(mrb, c2, "fuzz.rb");
                    mrb_load_irep_cxt(mrb, bin, c2);
                    mrbc_context_free(mrb, c2);
                }
            }
            if (bin) {
                mrb_free(mrb, bin);
            }
        }
    }

    mrbc_context_free(mrb, c);
    mrb_close(mrb);
    free(code);
    return 0;
}