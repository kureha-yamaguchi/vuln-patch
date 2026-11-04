#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>
#include <epan/epan.h>
#include <epan/wmem_scopes.h>

/* get_utf_8_string is a public (non-static) symbol in epan/charsets.c.
 * Declare it here; it is exported via epan/charsets.h but we declare
 * directly to avoid header-version drift. */
extern guint8 *get_utf_8_string(wmem_allocator_t *scope, const guint8 *ptr, gint length);

/* A conformant UTF-8 producer must emit only well-formed UTF-8.
 * g_utf8_validate() on the produced output must therefore succeed on
 * the entire returned string. If get_utf_8_string emits malformed
 * bytes (not U+FFFD replacement), that's a correctness bug. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Keep the PoC byte->API mapping: the bytes ARE the key/value buffer
     * that dissect_form_urlencoded() passed to get_utf_8_string(). In the
     * dissector, get_form_key_value() g_malloc's exactly the decoded
     * region and passes (next_offset - offset) as length. The root cause
     * is that get_utf_8_string walks 'length' bytes but reads continuation
     * bytes that may sit at/after the buffer end.
     *
     * To expose that faithfully (and let ASan catch any over-read), place
     * the fuzzed bytes at the END of a freshly g_malloc'd buffer sized to
     * exactly 'size', so the first byte after the buffer is guarded. */

    wmem_enter_packet_scope();

    /* --- EXPLORE before anchor: exercise with a tight, exact-size buffer
     * so that any read of ptr[length] lands on a redzone. This mirrors the
     * get_form_key_value() g_malloc(exact) allocation precisely. --- */
    {
        guint8 *buf = (guint8 *) g_malloc(size);
        memcpy(buf, data, size);

        /* length equals the real allocation: the anchored root-cause call. */
        guint8 *decoded = get_utf_8_string(wmem_packet_scope(), buf, (gint) size);

        if (decoded != NULL) {
            /* Oracle 1: output must be valid UTF-8. A correct U+FFFD
             * substitution scheme can never produce invalid UTF-8. */
            if (!g_utf8_validate((const char *) decoded, -1, NULL)) {
                fprintf(stderr, "[oracle:utf8-invalid-output] get_utf_8_string emitted malformed UTF-8\n");
                abort();
            }

            /* Oracle 2: idempotence. Re-decoding already-valid UTF-8 output
             * must reproduce it byte-for-byte; any divergence means the
             * decoder is lossy/unstable on well-formed input. */
            {
                gsize dlen = strlen((const char *) decoded);
                guint8 *recopy = (guint8 *) g_malloc(dlen ? dlen : 1);
                if (dlen)
                    memcpy(recopy, decoded, dlen);
                guint8 *decoded2 = get_utf_8_string(wmem_packet_scope(), recopy, (gint) dlen);
                if (decoded2 != NULL) {
                    if (strcmp((const char *) decoded, (const char *) decoded2) != 0) {
                        fprintf(stderr, "[oracle:utf8-not-idempotent] re-decoding valid UTF-8 changed the string\n");
                        abort();
                    }
                }
                g_free(recopy);
            }
        }

        g_free(buf);
    }

    /* --- Sibling path 1: lengths that exceed vs. undershoot the buffer.
     * The root cause is the length/allocation mismatch; drive variations
     * of 'length' against a guarded exact-size buffer so an over-read on a
     * truncated trailing multibyte sequence is caught. Only use a length
     * <= size here so we never ourselves over-read the input copy. --- */
    if (size >= 2) {
        /* carve a sub-length from the first byte */
        gint sublen = (gint) (data[0] % size);
        if (sublen > 0) {
            guint8 *buf = (guint8 *) g_malloc((size_t) sublen);
            memcpy(buf, data, (size_t) sublen);
            guint8 *decoded = get_utf_8_string(wmem_packet_scope(), buf, sublen);
            if (decoded != NULL &&
                !g_utf8_validate((const char *) decoded, -1, NULL)) {
                fprintf(stderr, "[oracle:utf8-invalid-output-sub] malformed UTF-8 on truncated length\n");
                abort();
            }
            g_free(buf);
        }
    }

    /* --- Sibling path 2: zero-length and single-byte edge cases that stress
     * the "continue" branches which append UNREPL at buffer boundaries. --- */
    {
        guint8 one[1];
        one[0] = data[size - 1];
        guint8 *decoded = get_utf_8_string(wmem_packet_scope(), one, 1);
        if (decoded != NULL &&
            !g_utf8_validate((const char *) decoded, -1, NULL)) {
            fprintf(stderr, "[oracle:utf8-invalid-single] malformed UTF-8 on single lead byte\n");
            abort();
        }
        /* length 0 path */
        (void) get_utf_8_string(wmem_packet_scope(), one, 0);
    }

    wmem_leave_packet_scope();

    return 0;
}