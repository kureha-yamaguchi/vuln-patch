#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>

#include <epan/wmem_scopes.h>
#include <epan/charsets.h>

/*
 * Root cause (epan/charsets.c:get_utf_8_string): when a multi-byte UTF-8
 * lead byte appears near the end of the buffer, the decoder advances `ptr`
 * and decrements `length`, then dereferences `*ptr` to validate the
 * continuation byte. The length bookkeeping and the pointer walk can
 * disagree with the real buffer bounds, causing a 1-byte heap READ past
 * the allocation (exactly the overflow seen in the urlencoded path, where
 * the buffer came from g_malloc in get_form_key_value).
 *
 * The original crash reached this through the WSP -> urlencoded dissector
 * stack. Here we drive the SAME byte shape straight into the public API
 * get_utf_8_string(), so the fault's innermost frame is reached along a
 * completely different call path (no packet dissection, no match_string).
 *
 * To make the over-read deterministically detectable (independent of
 * whatever ASan happens to see), we place the payload at the TAIL of a
 * freshly g_malloc'd buffer sized exactly to the payload length, so any
 * read at ptr[length] lands in redzone / next allocation.
 *
 * We also add a metamorphic oracle: get_utf_8_string must only read within
 * [ptr, ptr+length). We cannot observe reads directly, but we CAN assert
 * a correctness relation: decoding a prefix of length L must never depend
 * on bytes at or beyond index L. We compute the result on an exact-sized
 * copy and on a copy with a differing sentinel byte appended beyond the
 * buffer region we pass (length stays L). A correct decoder yields
 * identical output for both; a decoder that reads out of bounds may differ.
 */

static void
ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        wmem_init_scopes();
        inited = 1;
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size == 0)
        return 0;

    /* Cap to keep the harness fast and allocations sane. */
    if (size > 65536)
        size = 65536;

    gint length = (gint) size;

    wmem_allocator_t *scope = wmem_allocator_new(WMEM_ALLOCATOR_SIMPLE);

    /*
     * Copy A: exact-sized buffer. The last byte of the payload sits at the
     * very end of the allocation, so any read at index `length` is an
     * out-of-bounds read that ASan will flag -- reaching get_utf_8_string
     * via the public API rather than the urlencoded dissector.
     */
    guint8 *buf_a = (guint8 *) g_malloc((size_t) length);
    memcpy(buf_a, data, (size_t) length);

    guint8 *out_a = get_utf_8_string(scope, buf_a, length);

    /*
     * Copy B: same first `length` bytes, but with a differing sentinel byte
     * physically present at index `length` (buffer is length+1). We still
     * pass `length` (not length+1) to the API. A correct decoder, which only
     * reads [0, length), must produce byte-identical output to copy A.
     * If the implementation peeks at buf_b[length] to validate a trailing
     * continuation byte, the two outputs can diverge -- an out-of-bounds
     * read made observable as a behavioral difference.
     */
    guint8 *buf_b = (guint8 *) g_malloc((size_t) length + 1);
    memcpy(buf_b, data, (size_t) length);
    /* Choose a sentinel that is a valid continuation byte (0x80..0xbf) so
     * that if the decoder over-reads it, it is more likely to accept the
     * multibyte sequence and change the output. */
    buf_b[length] = 0xBF;

    guint8 *out_b = get_utf_8_string(scope, buf_b, length);

    if (out_a != NULL && out_b != NULL) {
        size_t la = strlen((const char *) out_a);
        size_t lb = strlen((const char *) out_b);
        if (la != lb || memcmp(out_a, out_b, la) != 0) {
            fprintf(stderr,
                "[oracle:utf8-trailing-byte-dependence] get_utf_8_string "
                "output depends on a byte beyond its length argument "
                "(len=%d, la=%zu, lb=%zu) -- out-of-bounds continuation-byte "
                "read\n", length, la, lb);
            abort();
        }
    }

    /*
     * Second oracle: decode with a sentinel chosen to be an INVALID
     * continuation byte (0x00) at index `length`. Again output must match
     * copy A for a bounds-respecting implementation.
     */
    guint8 *buf_c = (guint8 *) g_malloc((size_t) length + 1);
    memcpy(buf_c, data, (size_t) length);
    buf_c[length] = 0x00;
    guint8 *out_c = get_utf_8_string(scope, buf_c, length);

    if (out_a != NULL && out_c != NULL) {
        size_t la = strlen((const char *) out_a);
        size_t lc = strlen((const char *) out_c);
        if (la != lc || memcmp(out_a, out_c, la) != 0) {
            fprintf(stderr,
                "[oracle:utf8-trailing-byte-dependence2] get_utf_8_string "
                "output depends on a byte beyond its length argument "
                "(len=%d, la=%zu, lc=%zu)\n", length, la, lc);
            abort();
        }
    }

    g_free(buf_a);
    g_free(buf_b);
    g_free(buf_c);

    wmem_free_all(scope);
    wmem_allocator_destroy(scope);

    return 0;
}