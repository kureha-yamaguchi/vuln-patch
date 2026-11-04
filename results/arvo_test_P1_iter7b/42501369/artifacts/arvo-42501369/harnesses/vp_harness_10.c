#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H8: drive mrb_load_nstring_cxt directly with the raw (data,size) buffer,
 * emulating the mrdb_check_syntax caller: capture_errors = TRUE, no_exec
 * cleared so codegen + VM execution still run. This reaches the same
 * irep-generation -> mrb_top_run -> mrb_vm_run -> mrb_vm_exec path that
 * produced the bad irep in the PoC, but through the length-aware entry
 * under a different context-flag combination than the reference harness.
 *
 * We deliberately do NOT enable dump_result (that was the earlier harness's
 * self-inflicted "crash" via the verbose codedump text path).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    mrbc_context *c = mrbc_context_new(mrb);
    if (!c) {
        mrb_close(mrb);
        return 0;
    }

    /* Check-syntax style context: capture parser errors, keep execution on. */
    c->capture_errors = TRUE;
    c->no_exec = FALSE;
    c->dump_result = FALSE; /* never enable verbose debug dump here */

    /*
     * Pass the full raw buffer with its real length - no strlen, so embedded
     * NULs in the fuzz input reach the parser, letting it see the whole
     * payload (the PoC is 210699 bytes with no length prefix).
     */
    mrb_load_nstring_cxt(mrb, (const char *)data, size, c);

    mrbc_context_free(mrb, c);
    mrb_close(mrb);
    return 0;
}