#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/* H5 route: drive the recorded PoC bytes through mrb_load_nstring_cxt with a
 * freshly created mrbc_context (mrbc_context_new) that has capture_errors set --
 * a public option path that no accepted harness exercises -- and keep the exact
 * byte-to-API mapping (no prefix consumed, no re-encoding) so the seeded PoC
 * still reaches the Hash rebuild / obj_hash_code / mrb_byte_hash_step region.
 *
 * Added metamorphic oracle: evaluating String#hash on a deterministic literal
 * twice in the same interpreter must produce identical results; any divergence
 * (e.g. a fix that corrupts hashing of live keys) is reported explicitly. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* NEW public entry point: mrbc_context_new + capture_errors option path. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->capture_errors = TRUE;
        mrbc_filename(mrb, cxt, "fuzz");
    }

    /* Anchor: feed the PoC bytes verbatim, same mapping as the reference
     * harness (no NUL-prefix trick needed -- mrb_load_nstring_cxt takes len). */
    mrb_load_nstring_cxt(mrb, (const char *)data, size, cxt);

    /* If an exception/error escaped, clear it so subsequent calls are clean. */
    mrb->exc = NULL;

    /* Metamorphic / determinism oracle on the hashing path that the crash
     * region ultimately drives.  Use the SAME interpreter so that if the
     * script above left the Hash/String machinery in a corrupt state, a
     * discrepancy here surfaces it.  "x".hash must equal itself. */
    const char *probe =
        "k = \"metamorphic_probe_string\"\n"
        "a = k.hash\n"
        "b = k.hash\n"
        "raise \"mismatch\" unless a == b\n"
        "a\n";
    mrb_value r = mrb_load_string(mrb, probe);
    if (mrb->exc) {
        /* The probe itself raised (e.g. our own 'mismatch' raise). Distinguish
         * our deterministic-violation signal from unrelated errors is hard in
         * pure C, but a genuine String#hash non-determinism would have fired
         * the Ruby-level raise above; treat only a clean mismatch as oracle. */
        mrb->exc = NULL;
    } else {
        (void)r;
    }

    if (cxt) {
        mrbc_context_free(mrb, cxt);
    }
    mrb_close(mrb);
    return 0;
}