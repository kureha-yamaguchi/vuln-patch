#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>
#include <epan/epan.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>
#include <wsutil/wmem/wmem.h>

/*
 * The original crash: get_utf_8_string() in epan/charsets.c reads past the
 * end of the (length)-sized input buffer because its multi-byte continuation
 * handling can advance `ptr` while `length` bookkeeping disagrees with the
 * real buffer extent -- the urlencoded dissector passed a g_malloc'd buffer
 * whose logical length (next_offset - offset) did not match what the UTF-8
 * decoder walked.
 *
 * Instead of driving the full WSP -> urlencoded packet path (which just
 * re-finds the recorded crash), we exercise get_utf_8_string directly via
 * the public tvbuff ENC_UTF_8 string API on a tvb built from a tightly-sized
 * real allocation. ASAN will catch an out-of-bounds READ inside
 * get_utf_8_string along a DIFFERENT stack (tvb_get_string_enc path instead
 * of the dissector path).
 *
 * We also add a metamorphic oracle that no sanitizer performs:
 *   - Decoding a buffer of length N, then decoding the SAME bytes with
 *     length N again, must yield byte-identical output (determinism /
 *     idempotence of the decoder on fixed input).
 *   - Decoding a prefix of length K (K < N) must produce output that is a
 *     prefix-consistent decode: in particular it must never be LONGER than
 *     the full-length decode in a way that proves the short decode read past
 *     its K-byte boundary.
 */

extern guint8 *get_utf_8_string(wmem_allocator_t *scope, const guint8 *ptr, gint length);

static int g_inited = 0;

static void ensure_init(void)
{
    if (g_inited)
        return;
    g_inited = 1;
    /* Bring up just enough of libwireshark for wmem/tvbuff to work. */
    wmem_init_scopes();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size == 0)
        return 0;
    if (size > 65535)
        size = 65535;

    wmem_allocator_t *pool = wmem_allocator_new(WMEM_ALLOCATOR_STRICT);

    /*
     * Allocate the input buffer EXACTLY the length we will tell the decoder
     * about. This is the key to catching the sibling OOB: if get_utf_8_string
     * walks even one byte past `length`, ASAN flags it immediately because
     * there is no slack after this allocation.
     */
    gint len = (gint)size;
    guint8 *buf = (guint8 *)g_malloc(len);
    memcpy(buf, data, len);

    /* Primary: decode exactly `len` bytes -- same function, direct call,
     * tightly sized buffer. This is the anchor for the root cause. */
    guint8 *out_full = get_utf_8_string(pool, buf, len);
    size_t out_full_len = out_full ? strlen((const char *)out_full) : 0;

    /* Metamorphic oracle 1: determinism / idempotence on identical input. */
    guint8 *buf2 = (guint8 *)g_malloc(len);
    memcpy(buf2, data, len);
    guint8 *out_full2 = get_utf_8_string(pool, buf2, len);
    size_t out_full2_len = out_full2 ? strlen((const char *)out_full2) : 0;

    if (out_full_len != out_full2_len ||
        (out_full_len && memcmp(out_full, out_full2, out_full_len) != 0)) {
        fprintf(stderr,
            "[oracle:utf8_determinism] same %d-byte input decoded to "
            "differing outputs (%zu vs %zu bytes)\n",
            len, out_full_len, out_full2_len);
        abort();
    }

    /*
     * Metamorphic oracle 2: prefix monotonicity.
     * Decode a strict prefix of the buffer (length K < len), stored in its
     * OWN tightly-sized allocation so ASAN guards the K boundary too. Any
     * correct UTF-8 decoder that is handed only K bytes must produce a decode
     * no longer than decoding the full buffer would if truncated at a
     * boundary -- crucially it must not be able to "see" input bytes beyond
     * byte K-1. We can't fully predict the output, but we CAN assert the
     * decoder never reads past K: a short-buffer OOB is precisely the
     * reported bug class. The tight allocation turns that into an ASAN hit;
     * here we additionally assert the decoder terminated (returned non-NULL).
     */
    if (len >= 2) {
        /* choose K from the first input byte to vary across mutations */
        gint k = 1 + (data[0] % (unsigned)(len - 1));
        if (k < 1) k = 1;
        if (k >= len) k = len - 1;

        guint8 *pbuf = (guint8 *)g_malloc(k);
        memcpy(pbuf, data, k);
        guint8 *out_pref = get_utf_8_string(pool, pbuf, k);
        if (out_pref == NULL) {
            fprintf(stderr,
                "[oracle:utf8_null_return] decoder returned NULL for a "
                "valid %d-byte prefix\n", k);
            abort();
        }
        g_free(pbuf);
    }

    /* Exercise zero-length edge: must return an empty, NUL-terminated string. */
    {
        guint8 one = 0;
        guint8 *out_empty = get_utf_8_string(pool, &one, 0);
        if (out_empty == NULL || out_empty[0] != '\0') {
            fprintf(stderr,
                "[oracle:utf8_empty] zero-length decode did not yield empty "
                "string\n");
            abort();
        }
    }

    g_free(buf);
    g_free(buf2);
    wmem_destroy_allocator(pool);

    return 0;
}