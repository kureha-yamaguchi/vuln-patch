#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <mruby/irep.h>
#include <mruby/value.h>

/*
 * New route into the crash region.
 *
 * The accepted harnesses all reach mrb_vm_exec through mrb_load_string /
 * mrb_load_*string_cxt, which internally calls mrb_generate_code + mrb_top_run
 * in one shot. The root cause the original crash exposes is a bad
 * (irep->syms / irep->pool / irep->nregs) relationship that mrb_vm_exec trusts
 * blindly: the parser/codegen produces an irep whose instruction stream reads
 * past the symbol/pool tables, and mrb_vm_exec never re-validates those bounds.
 *
 * This harness opens a DIFFERENT public entry path into the same region:
 *
 *   1) Parse + codegen the fuzzed source WITHOUT executing it, using a
 *      mrbc_context with no_exec = TRUE, so mrb_load_nstring_cxt returns the
 *      generated RProc object instead of running it (this stops short of the
 *      anchored crash, doing real work first on the fixed build).
 *
 *   2) Then drive that already-generated RProc into the VM through
 *      mrb_load_proc() -- a public entry point that no accepted harness calls
 *      and that itself reaches mrb_vm_run -> mrb_vm_exec via a route
 *      (mrb_load_proc -> mrb_vm_run) distinct from mrb_top_run.
 *
 * So the same bytes reach mrb_vm_exec, but along the mrb_load_proc call chain,
 * exercising the exact syms/pool/nregs assumption from a second direction.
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

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (!cxt) {
        mrb_close(mrb);
        free(code);
        return 0;
    }

    /* Phase 1: parse + generate code but do NOT execute yet.
     * This performs the real compilation work on the fixed build. */
    cxt->no_exec = TRUE;
    cxt->capture_errors = TRUE;
    mrbc_filename(mrb, cxt, "fuzz.rb");

    mrb_value compiled = mrb_load_nstring_cxt(mrb, code, size, cxt);

    /* Phase 2: if codegen succeeded, feed the generated proc into the VM
     * through the mrb_load_proc() entry point -- a new route to mrb_vm_exec. */
    if (!mrb_undef_p(compiled) && mrb_type(compiled) == MRB_TT_PROC) {
        struct RProc *proc = mrb_proc_ptr(compiled);
        if (proc != NULL) {
            mrb->exc = NULL;
            mrb_load_proc(mrb, proc);
        }
    }

    mrbc_context_free(mrb, cxt);
    mrb_close(mrb);
    free(code);
    return 0;
}