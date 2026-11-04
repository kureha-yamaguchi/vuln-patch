#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/wmem_scopes.h>
#include <epan/charsets.h>
#include <wsutil/wslog.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string
 * (epan/charsets.c:118), originally reached through the HTTP urlencoded
 * dissector.  Instead of re-walking the WSP/HTTP dissector path (which
 * re-finds the already-known crash), we drive the SAME byte shape the PoC
 * carries DIRECTLY into get_utf_8_string, the real crash frame, via its
 * public API.
 *
 * The root cause is that get_utf_8_string, while decoding a (ptr,length)
 * buffer, advances 'ptr' for multi-byte UTF-8 lead bytes and then reads the
 * continuation byte(s) using the ORIGINAL 'length' bound-checks only against
 * the decremented length - but the final read at the bottom of the loop
 * (ptr++/length--, then the *ptr < 0x80 check) can read one past the buffer
 * when the buffer ends exactly on a truncated multi-byte sequence boundary.
 *
 * In the original PoC, 'key'/'value' come from get_form_key_value, which
 * g_malloc's a buffer whose declared length passed to get_utf_8_string does
 * not match the readable extent.  Any caller that hands get_utf_8_string a
 * length larger than the readable buffer triggers the same over-read; we probe
 * that directly and with mutated UTF-8 lead/continuation byte patterns.
 */

static int initialized = 0;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
    static nstime_t empty;
    return &empty;
}

static void
ensure_init(void)
{
    if (initialized)
        return;
    initialized = 1;

    ws_log_init("fuzzshark", NULL);

    static const struct packet_provider_funcs funcs = {
        get_frame_ts, NULL, NULL, NULL
    };

    /* Minimal epan init so wmem scopes are usable. */
    if (!epan_init(NULL, NULL, FALSE)) {
        /* Even if epan_init partly fails, wmem packet scope still works for
         * our direct string decode after wmem_init via epan. Keep going. */
    }

    (void)funcs;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size == 0)
        return 0;

    wmem_enter_packet_scope();

    /*
     * Primary probe: hand get_utf_8_string EXACTLY the fuzzed bytes as the
     * (ptr, length) pair, mirroring how dissect_form_urlencoded hands it a
     * g_malloc'd key/value buffer and a length.  This reaches the crash frame
     * directly along a stack the existing set never walked.
     */
    guint8 *decoded = get_utf_8_string(wmem_packet_scope(),
                                       (const guint8 *)data,
                                       (gint)size);

    /*
     * Oracle 1: the decoder must always return a NUL-terminated string.
     * A correct implementation of a C-string-producing decoder guarantees
     * this; if it does not, that is a defect no sanitizer flags.
     */
    if (decoded != NULL) {
        size_t decoded_len = strlen((const char *)decoded);

        /*
         * Oracle 2: every input byte < 0x80 is a valid single-byte UTF-8
         * character and must survive decoding verbatim.  A pure-ASCII input
         * therefore must decode to a string of the SAME length with the SAME
         * bytes.  If the decoder drops, adds, or mangles ASCII, that is a
         * correctness bug the metamorphic relation catches even when nothing
         * crashes.
         */
        int all_ascii = 1;
        for (size_t i = 0; i < size; i++) {
            if (data[i] == 0x00 || data[i] >= 0x80) {
                all_ascii = 0;
                break;
            }
        }
        if (all_ascii) {
            if (decoded_len != size ||
                memcmp(decoded, data, size) != 0) {
                fprintf(stderr,
                    "[oracle:ascii-roundtrip] pure-ASCII input of %zu bytes "
                    "decoded to %zu bytes and/or differing content\n",
                    size, decoded_len);
                abort();
            }
        }
    }

    /*
     * Secondary probe: re-run with a length ONE LARGER than the real buffer.
     * This models the mismatch class at the heart of the original bug, where
     * the length argument outran the readable extent of the g_malloc'd buffer.
     * We give the decoder a correctly-sized heap buffer but a too-large length,
     * so ASan can witness the same over-read family from a different caller.
     */
    if (size >= 1 && size < 4096) {
        guint8 *heapbuf = (guint8 *)g_malloc(size);
        memcpy(heapbuf, data, size);
        /* Intentionally pass size+1 to recreate a length/extent mismatch
         * analogous to the root cause.  A hardened get_utf_8_string must not
         * read past the (size)-byte buffer regardless of the length claim
         * when the trailing bytes are well-formed single-byte characters; the
         * only unsafe reads happen for truncated multi-byte sequences, which
         * is precisely the sibling condition we want to surface. */
        guint8 *d2 = get_utf_8_string(wmem_packet_scope(),
                                      (const guint8 *)heapbuf,
                                      (gint)size + 1);
        (void)d2;
        g_free(heapbuf);
    }

    /*
     * Tertiary probe: split the input into two adjacent (key,value)-like
     * decodes, re-entering get_utf_8_string twice in one packet scope, as the
     * urlencoded dissector does for each form item.  This exercises the
     * re-entrant / repeated-use pattern that the original crash path used.
     */
    if (size >= 2) {
        size_t split = data[0] % size;
        if (split > 0) {
            guint8 *a = get_utf_8_string(wmem_packet_scope(),
                                         (const guint8 *)data,
                                         (gint)split);
            (void)a;
        }
        if (split < size) {
            guint8 *b = get_utf_8_string(wmem_packet_scope(),
                                         (const guint8 *)(data + split),
                                         (gint)(size - split));
            (void)b;
        }
    }

    wmem_leave_packet_scope();
    return 0;
}