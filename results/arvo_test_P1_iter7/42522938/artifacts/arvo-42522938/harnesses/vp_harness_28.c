#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/error.h>
#include <mruby/string.h>
#include <mruby/hash.h>
#include <mruby/value.h>
#include <mruby/class.h>

/* H5: mrb_hash_set barrier-ordering root cause.
 *
 * Anchor: the PoC bytes drive mrb_load_string exactly as the reference
 * harness does (NUL-terminated copy, no re-encoding), so the recorded
 * crash site (hash rebuild re-hashing keys through user #hash while an
 * incremental GC sweep frees a not-yet-barriered key) is still reachable.
 *
 * New route: after loading, we take the same fuzz bytes and feed them
 * through mrb_make_exception() -- a public C entry point NOT exercised by
 * the accepted set.  mrb_make_exception -> mrb_funcall_argv re-enters the
 * VM with the same funcall-into-VM-during-allocation pattern that the
 * root cause describes, but reached from exception construction rather
 * than Hash#[]=.  We do this under deliberate GC pressure so that any
 * key/value whose field write-barrier is applied only after h_set returns
 * can be swept mid-rebuild.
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

    /* ANCHOR: same bytes-to-API mapping as the reference harness.
     * This is the direct route to the recorded crash site. */
    mrb_load_string(mrb, code);

    /* If the script raised, clear it so the exploration below runs cleanly
     * on the fixed build (and so the fuzzer can go deeper). */
    if (mrb->exc) {
        mrb->exc = NULL;
    }

    /* NEW ROUTE: drive the same fuzz bytes into mrb_make_exception, a public
     * entry point into mrb_funcall_argv not used by the accepted set.
     * We build a message String from the raw bytes (field write-barrier
     * ordering for that String is exactly what H5 interrogates) and ask the
     * runtime to materialise an exception from it, which re-enters the VM. */
    {
        int ai = mrb_gc_arena_save(mrb);

        /* Force incremental GC into an active state so a sweep can race the
         * table/exception construction that follows. */
        mrb_full_gc(mrb);
        mrb_incremental_gc(mrb);

        /* message string carved directly from the fuzz payload */
        mrb_value msg = mrb_str_new(mrb, code, (mrb_int)size);

        /* Exercise mrb_make_exception with a StandardError class as the exc
         * argument and the fuzzed string as the message.  This dispatches
         * through mrb_funcall_argv (the shared re-entrant pattern). */
        struct RClass *exc_class = mrb_class_get(mrb, "StandardError");
        if (exc_class) {
            mrb_value excv = mrb_obj_value(exc_class);
            mrb_make_exception(mrb, excv, msg);
            if (mrb->exc) {
                mrb->exc = NULL;
            }
        }

        /* Also drive the string itself through make_exception as the first
         * argument, a different dialect of the same call. */
        mrb_make_exception(mrb, msg, msg);
        if (mrb->exc) {
            mrb->exc = NULL;
        }

        /* Keep stressing the collector so any key/value inserted into
         * internal tables during the above funcalls, before its field
         * write-barrier lands, can be swept. */
        mrb_incremental_gc(mrb);
        mrb_full_gc(mrb);

        mrb_gc_arena_restore(mrb, ai);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}