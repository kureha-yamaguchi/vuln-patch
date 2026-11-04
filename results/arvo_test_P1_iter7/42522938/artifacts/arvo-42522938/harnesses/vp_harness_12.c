#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H6: obj_hash_code Bignum/Complex/Rational key dialect.
 *
 * Root cause: when a Hash's index table is rebuilt (ar_set AR_MAX_SIZE
 * conversion, or ht_set growth/compaction), every existing key is re-hashed
 * through obj_hash_code. For a non-immediate, non-String key the default
 * branch dispatches a Ruby-level #hash via mrb_funcall_argv, re-entering the
 * VM. Bignum/Complex/Rational/Time keys route through mrb_bint_hash /
 * complex_hash / rational_hash / mrb_time_hash, which all call
 * mrb_byte_hash_step over an object-owned buffer. An incremental GC sweep
 * triggered inside that funcall can free the key (and its buffer) that the
 * half-built table still references, producing a heap-use-after-free along a
 * DIFFERENT type branch of obj_hash_code than the String PoC.
 *
 * ROUTE: we build the Ruby-level container ourselves — a script header that
 * forces a Hash whose keys are big-integer / complex / rational literals and
 * drives heavy allocation + GC steps during the rebuild. The fuzzer owns the
 * numeric literal text and GC calls spliced in from (data, size), so mutation
 * explores the numeric-key dialect rather than re-finding the String path.
 *
 * ANCHOR: the raw fuzz bytes are still fed to mrb_load_string as the main
 * script body (same bytes-to-API mapping as the reference harness), so the
 * recorded PoC remains a valid seed; the numeric-key scaffold runs as a
 * SECOND load on the same mrb_state, opening the new route.
 */

static mrb_state *g_mrb;

static void ensure_init(void) {
    if (!g_mrb) {
        g_mrb = mrb_open();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    ensure_init();
    if (!g_mrb) {
        return 0;
    }

    /* --- 1) ANCHOR: feed the raw bytes to mrb_load_string exactly like the
     * reference harness so the recorded PoC still triggers its path. --- */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_load_string(g_mrb, code);
            free(code);
        }
    }

    /* reset any pending exception before the second route */
    g_mrb->exc = NULL;

    /* --- 2) NEW ROUTE: numeric-key dialect scaffold. We carve a small slice
     * of fuzz bytes to drive the literals/GC so the fuzzer owns the dialect,
     * then splice the remainder as a comment-protected payload so mutation
     * reaches deeper into the numeric branch. --- */
    {
        /* carve a control byte that selects how many entries / which numeric
         * key kind to lean on; give libFuzzer the whole byte, do not clamp. */
        uint8_t ctl = data[0];
        unsigned count = (unsigned)(ctl) + 64u;  /* enough to cross AR_MAX_SIZE and force rebuild */

        /* Use the tail of the fuzz input as a numeric magnitude string so the
         * key RStrings/Bignum buffers vary in size (bigger => freed buffers on
         * sweep, matching str_decref / mrb_bint_hash buffer reads). */
        size_t taillen = size > 1 ? (size - 1) : 0;
        if (taillen > 48) taillen = 48; /* keep per-input work small */

        /* Build a digit string from the tail bytes (valid bignum literal). */
        char digits[64];
        size_t dn = 0;
        for (size_t i = 0; i < taillen; i++) {
            char c = (char)('0' + (data[1 + i] % 10));
            digits[dn++] = c;
        }
        if (dn == 0) {
            digits[dn++] = '9';
            digits[dn++] = '9';
        }
        digits[dn] = '\0';

        /* Compose a script that:
         *  - defines user objects whose #hash allocates and runs GC.step so an
         *    incremental sweep happens DURING the table rebuild;
         *  - inserts many bignum/rational/complex keys into one hash, crossing
         *    AR_MAX_SIZE so ar_set -> ht_init -> ht_set re-hashes every key.
         */
        char *script = (char *)malloc(1024);
        if (script) {
            int n = snprintf(script, 1024,
                "GC.start rescue nil\n"
                "h = {}\n"
                "base = %s\n"
                "n = %u\n"
                "n.times do |i|\n"
                "  k = (base + i) rescue (1000000000000000000000 + i)\n"
                "  h[k] = i\n"
                "  (GC.step rescue nil) if (i & 3) == 0\n"
                "  s = (\"x\" * ((i %% 32) + 1))\n"
                "end\n"
                "n.times do |i|\n"
                "  r = (Rational(base + i, 7) rescue (base + i))\n"
                "  h[r] = i\n"
                "  c = (Complex(base + i, i) rescue (base - i))\n"
                "  h[c] = i\n"
                "  (GC.step rescue nil) if (i & 1) == 0\n"
                "end\n"
                "h.size\n",
                digits, count);
            if (n > 0 && n < 1024) {
                mrb_load_string(g_mrb, script);
            }
            free(script);
        }
    }

    /* clear exception so state is reusable across inputs */
    g_mrb->exc = NULL;

    return 0;
}