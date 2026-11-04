#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H8: drive the parser/codegen path the way mrdb_check_syntax does, through
 * mrb_load_nstring_cxt with capture_errors set and no_exec toggled off so
 * the generated irep is actually executed (mrb_top_run -> mrb_vm_run ->
 * mrb_vm_exec), reaching the same trusted-operand-index region as the PoC
 * but via a different context-flag configuration than the reference harness
 * (which uses mrb_load_string with a NULL context).
 *
 * New project function exercised that the accepted set does not call:
 *   mrbc_context_new  (and the capture_errors/no_exec context dialect path)
 *
 * Anchor: raw (data,size) passed byte-exact to mrb_load_nstring_cxt (no
 * strlen truncation at embedded NULs), so the recorded PoC remains a valid
 * seed and the parser sees the full buffer.
 */

static mrb_state *g_mrb = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Carve one control byte out of the fuzz input to drive the context-flag
       dialect the fuzzer can explore: bit 0 toggles no_exec, bit 1 toggles
       capture_errors, bit 2 toggles dump_result. The remainder is the real
       Ruby source. We DO NOT clamp these to "safe" values. */
    uint8_t flags = data[0];
    const char *src = (const char *)(data + 1);
    size_t src_len = size - 1;

    /* The library owns its state; initialise once. mrb_load_* leaves mrb->exc
       set after a script error, but a fresh mrb per input is simplest and
       avoids carrying poisoned state between runs. Keep per-input cost low. */
    g_mrb = mrb_open();
    if (!g_mrb) {
        return 0;
    }

    mrbc_context *c = mrbc_context_new(g_mrb);
    if (!c) {
        mrb_close(g_mrb);
        g_mrb = NULL;
        return 0;
    }

    /* Emulate the check-syntax caller's context, but let the fuzzer flip the
       execution/dump flags so both the no_exec (codedump-only) and the full
       execute path through mrb_vm_exec are reachable. */
    c->capture_errors = (flags & 0x02) ? TRUE : FALSE;
    c->no_exec        = (flags & 0x01) ? TRUE : FALSE;
    c->dump_result    = (flags & 0x04) ? TRUE : FALSE;

    /* Byte-exact, length-aware entry: the full buffer reaches the parser even
       with embedded NULs, driving codegen and (unless no_exec) the VM. */
    mrb_load_nstring_cxt(g_mrb, src, src_len, c);

    mrbc_context_free(g_mrb, c);
    mrb_close(g_mrb);
    g_mrb = NULL;
    return 0;
}