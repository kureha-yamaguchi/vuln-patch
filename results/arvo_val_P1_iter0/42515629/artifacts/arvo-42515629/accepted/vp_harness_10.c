#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>
#include <epan/wmem_scopes.h>
#include <epan/charsets.h>

/* get_utf_8_string is declared in epan/charsets.h and has external linkage:
 *   guint8 *get_utf_8_string(wmem_allocator_t *scope, const guint8 *ptr, gint length);
 * It is the innermost crash frame. The PoC reached it through
 * dissect_form_urlencoded -> get_utf_8_string with length == strlen(key),
 * i.e. length equal to the size of a g_malloc'd NUL-terminated buffer.
 *
 * Root cause: when a multi-byte UTF-8 lead byte sits at the tail of the
 * buffer, get_utf_8_string dereferences *ptr for the continuation byte
 * *before* re-checking that length is still > 0, over-reading past the
 * buffer. We reproduce that assumption violation here by handing the
 * function a heap buffer of EXACTLY 'length' bytes (no slack, no NUL),
 * so any one-past-the-end READ lands in an ASan redzone.
 */

static void run_exact(wmem_allocator_t *scope, const uint8_t *data, size_t len)
{
    if (len == 0)
        return;

    /* Exact-sized copy: no trailing NUL, no padding. Any read of
     * buf[len] (or beyond) is a genuine heap-buffer-overflow, exactly
     * the class of bug observed in the original crash. */
    guint8 *buf = (guint8 *) g_malloc(len);
    memcpy(buf, data, len);

    /* length argument set to the true buffer size, mirroring how
     * dissect_form_urlencoded passes next_offset - offset. */
    guint8 *out = get_utf_8_string(scope, buf, (gint) len);

    /* Metamorphic / sanity oracle: the result of decoding must be a
     * valid NUL-terminated UTF-8 string whose decoded length never
     * depends on bytes past the input. We only check that the output
     * pointer is usable; glib's validator confirms well-formedness. */
    if (out != NULL) {
        /* Touch the whole output so any corruption surfaces. */
        size_t olen = strlen((const char *) out);
        if (!g_utf8_validate((const char *) out, (gssize) olen, NULL)) {
            /* get_utf_8_string is documented to always produce valid
             * UTF-8 (replacing malformed subparts with UNREPL). A
             * non-valid result means the sanitising contract broke. */
            fprintf(stderr,
                "[oracle:utf8-output-not-valid] get_utf_8_string returned "
                "non-UTF-8 output for a %zu-byte input\n", len);
            abort();
        }
    }

    g_free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* wmem must be initialised once; use the packet scope the real
     * dissectors use (pinfo->pool is a packet-scoped allocator). */
    static int inited = 0;
    if (!inited) {
        wmem_init();
        inited = 1;
    }

    wmem_enter_packet_scope();
    wmem_allocator_t *scope = wmem_packet_scope();

    /* Primary path: exact-sized buffer, length == size.
     * This is the direct analogue of the key/value decode in
     * dissect_form_urlencoded that produced the original overflow,
     * but without the g_malloc(length+1) slack that sometimes hides it. */
    run_exact(scope, data, size);

    /* Explore sibling lengths around the anchor: feed the same bytes
     * but tell the function the buffer is shorter than it is, and run
     * every suffix. This drives the "lead byte at the tail" branch for
     * many different tail positions, probing the length-vs-ptr race at
     * every boundary rather than only the end of the PoC. */
    {
        /* Use the first byte to pick how many prefix lengths to try,
         * but never hard-code the PoC itself. */
        size_t trials = (size < 8) ? size : 8;
        for (size_t i = 1; i <= trials; i++) {
            size_t sub = (size * i) / 8;
            if (sub == 0)
                continue;
            run_exact(scope, data, sub);
        }

        /* Also run each non-empty suffix so a multi-byte lead byte can
         * land exactly at the final offset of a tightly-sized buffer. */
        for (size_t off = 0; off < size && off < 8; off++) {
            run_exact(scope, data + off, size - off);
        }
    }

    wmem_leave_packet_scope();
    return 0;
}