#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Copy into a NUL-terminated buffer so the parser/codegen sees exactly the
     * PoC bytes. We still pass the true length to the length-aware entry, which
     * is what makes the PoC a valid seed for this path (same bytes, no strlen
     * truncation at embedded NULs). */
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

    /* H3 route: drive mrb_load_exec through the length-aware entry with
     * dump_result enabled, so mrb_codedump_all walks the generated irep's
     * syms/pool arrays by operand index BEFORE (and in addition to) the VM
     * executing them. This opens the codedump traversal of the irep arrays as
     * a new route into the same trusted-operand-index region, exercising
     * mrbc_context_new / c->dump_result paths not driven by the anchor. */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        /* Carve a control bit from the first byte to let the fuzzer also
         * explore the plain-exec variant of the same path, while the PoC's
         * first byte (0x21 '!') keeps dump_result enabled -> codedump runs. */
        c->dump_result = (data[0] & 1) ? TRUE : FALSE;
        c->no_exec = FALSE;

        /* mrb_load_nstring_cxt -> mrb_load_exec:
         *   if dump_result: mrb_codedump_all(mrb, proc) traverses irep arrays
         *   then mrb_top_run -> mrb_vm_run -> mrb_vm_exec executes the irep */
        mrb_load_nstring_cxt(mrb, code, size, c);

        mrbc_context_free(mrb, c);
    } else {
        /* Fallback: still reach the region via the length-aware path. */
        mrb_load_nstring(mrb, code, size);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}