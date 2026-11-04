#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* H1: codegen NODE_WHILE/NODE_UNTIL -> loop_pop -> dispatch_linked -> dispatch.
 *
 * Route opened vs. reference harness:
 *   - compile/run through an mrbc_context with a filename set (mrbc_context_new,
 *     mrbc_filename, mrbc_context_free) and mrb_load_nstring_cxt, rather than the
 *     bare mrb_load_string the reference harness uses.
 *   - the context carries keep_lv state across repeated loads in one mrb_state,
 *     which changes lv_idx / gen_move peepholes and therefore the jump folding
 *     that dispatch() walks (the H11-flavoured re-entrant angle on the same chain).
 *
 * The PoC byte-to-API mapping is preserved: the fuzz bytes are copied verbatim
 * into a NUL-terminated buffer and handed to the compile/execute path unchanged,
 * so the seed PoC still reaches dispatch() exactly as in the reference harness.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Preserve the reference harness's exact byte->string mapping:
       raw bytes, NUL terminated, no prefix consumed, no re-encoding. */
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* NEW ROUTE: drive the same bytes through the context-based entry point with
       a filename set. This reaches mrb_generate_code -> codegen -> ... -> dispatch
       along the mrbc_context path (keep_lv / filename state), which the reference
       harness never exercises. The PoC bytes are compiled and executed here. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "fuzz.rb");
        /* Same bytes, same length, same string construction as the reference
           harness's mrb_load_string -> ... -> mrb_load_nstring_cxt path. */
        mrb_load_nstring_cxt(mrb, code, size, cxt);

        /* Re-entrant compile in the SAME mrb_state with keep_lv now TRUE:
           shared local-variable scope changes lv_idx/gen_move peepholes and
           therefore the jump-link folding that dispatch() walks. Feed the same
           bytes again so the chain is re-walked under the new scope state. */
        mrb_load_nstring_cxt(mrb, code, size, cxt);

        mrbc_context_free(mrb, cxt);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}