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
 * Route:
 *   mrbc_context_new + c->no_exec = TRUE
 *     -> mrb_load_nstring_cxt(data,size,c)       (compile only, returns proc value)
 *     -> mrb_dump_irep(proc->body.irep, ...)     (serialize the irep)
 *     -> mrb_load_irep_cxt(bin, c2)              (reload + run through the VM)
 *
 * The compile step drives the SAME codegen / dispatch / dispatch_linked chain
 * that the original crash walks.  A corrupted jump-link chain that does NOT
 * overflow the iseq at codegen time can still leave bad 16-bit JMP operands in
 * the dumped irep; reloading and executing it re-exercises those jumps in the
 * VM unchecked.  mrb_dump_irep and mrb_load_irep_cxt are not called by any
 * accepted harness, so this opens a fresh route into the region.
 *
 * The fuzzer owns only the Ruby source bytes (passed as-is, no re-encoding,
 * so the recorded PoC remains a valid seed for the compile step).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* NUL-terminated copy of the fuzz bytes, exactly like the reference harness. */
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

    /* ---- compile-only pass ---- */
    mrbc_context *c = mrbc_context_new(mrb);
    if (!c) {
        mrb_close(mrb);
        free(code);
        return 0;
    }
    c->no_exec = TRUE;               /* make mrb_load_exec return the proc, not run it */
    mrbc_filename(c, "fuzz.rb");

    mrb_value pv = mrb_load_nstring_cxt(mrb, code, size, c);

    /* Only proceed when compilation produced a real proc. */
    if (!mrb_undef_p(pv) && mrb_type(pv) == MRB_TT_PROC) {
        struct RProc *proc = mrb_proc_ptr(pv);
        if (proc && !MRB_PROC_CFUNC_P(proc) && proc->body.irep) {
            const mrb_irep *irep = proc->body.irep;

            /* ---- dump the irep that codegen produced ---- */
            uint8_t *bin = NULL;
            size_t bin_size = 0;
            int dr = mrb_dump_irep(mrb, irep,
                                   DUMP_ENDIAN_NAT | DUMP_DEBUG_INFO,
                                   &bin, &bin_size);

            if (dr == MRB_DUMP_OK && bin && bin_size > 0) {
                /* ---- reload and run the serialized irep ---- */
                mrbc_context *c2 = mrbc_context_new(mrb);
                if (c2) {
                    mrbc_filename(c2, "fuzz.rb");
                    /* c2->no_exec stays FALSE: the reloaded irep is executed,
                       driving the VM over whatever jump operands the dumped
                       chain carried. */
                    mrb_load_irep_cxt(mrb, bin, c2);
                    mrbc_context_free(mrb, c2);
                }
                mrb_free(mrb, bin);
            }
        }
    }

    mrbc_context_free(mrb, c);
    mrb_close(mrb);
    free(code);
    return 0;
}