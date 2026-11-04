#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <mruby/irep.h>
#include <mruby/dump.h>

/*
 * H9: mrb_load_irep_cxt route.
 *
 * Compile the fuzz bytes with no_exec=TRUE (reaching generate_code/codegen/
 * dispatch/dispatch_linked without running the VM), then dump the produced
 * irep to an in-memory binary and reload+run it via mrb_load_irep_cxt. This
 * drives the jump offsets that dispatch() wrote (possibly from a stale/
 * corrupted jump-link chain) through a parallel entry point that no accepted
 * harness exercises. On the fixed build the whole path runs and the fuzzer
 * explores the reload+execute route from there.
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

    /* Compile only: parse + generate_code -> codegen -> dispatch chain walk. */
    mrb_value v = mrb_load_nstring_cxt(mrb, code, size, c);

    if (!mrb_undef_p(v) && mrb_type(v) == MRB_TT_PROC) {
        struct RProc *proc = mrb_proc_ptr(v);
        if (proc && proc->body.irep) {
            uint8_t *bin = NULL;
            size_t bin_size = 0;

            /* Dump the compiled irep to an in-memory buffer. The flag value
             * 0 selects the native endianness / no special options and is a
             * stable integer argument that does not depend on macro names. */
            int rc = mrb_dump_irep(mrb, proc->body.irep, 0, &bin, &bin_size);

            if (rc == MRB_DUMP_OK && bin && bin_size > 0) {
                mrbc_context *c2 = mrbc_context_new(mrb);
                if (c2) {
                    mrbc_filename(mrb, c2, "fuzz.rb");
                    /* Reload and run: exercises the jump offsets written by
                     * dispatch() via the parallel mrb_load_irep_cxt path. */
                    mrb_load_irep_cxt(mrb, bin, c2);
                    if (mrb->exc) {
                        mrb->exc = NULL;
                    }
                    mrbc_context_free(mrb, c2);
                }
            }

            if (bin) {
                mrb_free(mrb, bin);
            }
        }
    }

    if (mrb->exc) {
        mrb->exc = NULL;
    }

    mrbc_context_free(mrb, c);
    mrb_close(mrb);
    free(code);
    return 0;
}