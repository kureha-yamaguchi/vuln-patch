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
 * Compile the fuzz bytes as Ruby source with no_exec=TRUE so codegen runs
 * (reaching dispatch / dispatch_linked / codegen along the same route as the
 * original crash), then dump the generated irep to an in-memory buffer with
 * mrb_dump_irep and reload + execute it via mrb_load_irep_cxt.  This exercises
 * a parallel entry point that no accepted harness has driven: the jump offsets
 * that dispatch() wrote get serialized and re-executed by the VM, so a chain
 * that dispatch left with an out-of-range JMP target becomes a VM-level fault
 * rather than (or in addition to) the compile-time read overflow.
 *
 * The main input mapping matches the reference harness: (data,size) -> a
 * NUL-terminated copy passed to the string-load path, so the recorded PoC is a
 * valid seed.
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
    c->no_exec = TRUE;

    /* Compile-only: runs codegen (dispatch / dispatch_linked / codegen),
       returns the proc wrapping the generated irep without executing it. */
    mrb_value v = mrb_load_nstring_cxt(mrb, code, size, c);

    if (mrb_type(v) == MRB_TT_PROC) {
        struct RProc *proc = mrb_proc_ptr(v);
        if (proc && proc->body.irep) {
            uint8_t *bin = NULL;
            size_t bin_size = 0;

            /* Serialize the irep (carries the jump offsets dispatch wrote). */
            int rc = mrb_dump_irep(mrb, proc->body.irep,
                                   DUMP_ENDIAN_NAT | DUMP_DEBUG_INFO,
                                   &bin, &bin_size);

            if (rc == MRB_DUMP_OK && bin && bin_size > 0) {
                /* Parallel entry point: reload and execute the dumped irep. */
                mrbc_context *c2 = mrbc_context_new(mrb);
                if (c2) {
                    mrbc_filename(mrb, c2, "fuzz.rb");
                    mrb_load_irep_cxt(mrb, bin, c2);
                    mrbc_context_free(mrb, c2);
                }
                else {
                    mrb_load_irep(mrb, bin);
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