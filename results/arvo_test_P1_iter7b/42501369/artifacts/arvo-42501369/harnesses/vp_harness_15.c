#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>

#include <stdint.h>
#include <stddef.h>

/*
 * H4: mrb_vm_run tr
 *
 * Root cause: the VM trusts irep->nregs and the operand indexes emitted by
 * codegen. mrb_vm_run computes nregs from irep->nregs and extends the stack to
 * exactly that many registers; mrb_vm_exec then dereferences regs[a] for
 * operand 'a'. If a crafted Ruby source produces an irep that under-reports
 * nregs relative to the 'a' operand actually used, the regs[a] access in
 * mrb_vm_exec overflows the stack mrb_vm_run just sized.
 *
 * Reference harness route: mrb_load_string -> ... -> mrb_vm_run -> mrb_vm_exec.
 * This harness takes a DISTINCT route into the same region: it compiles the
 * fuzzed source to a proc WITHOUT executing it (no_exec context), inspects the
 * generated irep's nregs field itself, then drives that proc into the VM via
 * mrb_top_run with an explicit stack_keep carved from the fuzz bytes. That
 * stack_keep is the controlling field at the mrb_vm_run stack-sizing site
 * (stack_keep > nregs path) and is given to the fuzzer unclamped.
 *
 * New project functions used that no accepted harness combines on this path:
 *   mrbc_context_new, mrbc_context_free (no_exec), mrb_proc_ptr, mrb_top_run
 *   driven from a separately-generated proc with a fuzz-controlled stack_keep.
 *
 * An explicit oracle also flags an irep whose nregs is implausibly small for a
 * non-trivial iseq — a relation a correct codegen must not violate.
 */

/* mrb_top_run is public API in src/vm.c; declare it (present in compile path). */
MRB_API mrb_value mrb_top_run(mrb_state *mrb, const struct RProc *proc,
                              mrb_value self, mrb_int stack_keep);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Carve a stack_keep value from the first 2 bytes; give the fuzzer the
     * whole 16-bit range (NOT clamped to anything safe). The payload is the
     * rest of the bytes, used verbatim as Ruby source (same bytes-to-API
     * mapping as the reference harness). */
    mrb_int stack_keep = (mrb_int)((uint32_t)data[0] | ((uint32_t)data[1] << 8));

    const uint8_t *src = data + 2;
    size_t src_len = size - 2;

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    mrbc_context *c = mrbc_context_new(mrb);
    if (!c) {
        mrb_close(mrb);
        return 0;
    }

    /* First pass: compile to a proc but do NOT execute it. This reaches
     * mrb_load_exec -> mrb_generate_code (the codegen that sizes irep->nregs)
     * without entering mrb_vm_run yet, so we can inspect the irep. */
    c->no_exec = TRUE;

    mrb_value pv = mrb_load_nstring_cxt(mrb, (const char *)src, src_len, c);

    if (mrb_type(pv) == MRB_TT_PROC) {
        struct RProc *proc = mrb_proc_ptr(pv);
        const mrb_irep *irep = (proc && !MRB_PROC_CFUNC_P(proc))
                                   ? proc->body.irep
                                   : NULL;

        if (irep) {
            /* Oracle: a non-trivial iseq must declare at least enough
             * registers to hold self (reg 0) plus whatever it manipulates.
             * A real codegen always reserves >= 1 register for a proc that
             * has any instructions. nregs == 0 with a non-empty iseq means the
             * stack-sizing assumption at mrb_vm_run is being handed a value
             * that cannot support the operands mrb_vm_exec will dereference. */
            if (irep->ilen > 0 && irep->nregs == 0) {
                fprintf(stderr,
                        "[oracle:nregs-zero] irep has %u instructions but "
                        "nregs==0 (regs[a] will overflow stack sized by "
                        "mrb_vm_run)\n",
                        (unsigned)irep->ilen);
                abort();
            }

            /* Distinct route into mrb_vm_run: drive the freshly-generated proc
             * into the VM ourselves via mrb_top_run, passing the fuzz-carved
             * stack_keep. This exercises the stack_keep > nregs branch in
             * mrb_vm_run (nregs = stack_keep; mrb_stack_extend(nregs)) with an
             * attacker-influenced value rather than the keep=0 the normal
             * driver uses. */
            MRB_PROC_SET_TARGET_CLASS(proc, mrb->object_class);
            mrb_top_run(mrb, proc, mrb_top_self(mrb), stack_keep);
        }
    }

    mrbc_context_free(mrb, c);
    mrb_close(mrb);
    return 0;
}