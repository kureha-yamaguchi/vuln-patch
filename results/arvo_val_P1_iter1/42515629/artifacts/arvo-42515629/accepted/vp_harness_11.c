#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>
#include <epan/epan.h>
#include <epan/wmem_scopes.h>
#include <epan/charsets.h>
#include <wsutil/wslog.h>

/* get_utf_8_string is a public function (epan/charsets.h) though under-fuzzed:
 * no existing target reaches it. We drive it directly, placing the input at the
 * tail of its own allocation so any continuation-byte over-read past
 * ptr[length-1] is flagged by ASan — the exact root cause of the WSP/urlencoded
 * heap-buffer-overflow. */

static int inited = 0;

static void ensure_init(void)
{
    if (inited) return;
    inited = 1;
    ws_log_init("fuzz", NULL);
    /* Minimal epan bring-up for wmem scopes. If epan_init is unavailable at
     * link time we still have wmem via the lightweight path below, but
     * epan_init is the supported way to get working allocators. */
    wmem_init();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1)
        return 0;

    /* Carve: first byte selects a nominal "length" relative to payload,
     * exercising the case where the caller-declared length and the real
     * buffer extent diverge the way dissect_form_urlencoded's g_malloc'd
     * key/value buffers can. */
    size_t payload_len = size - 1;
    const uint8_t *payload = data + 1;
    uint8_t sel = data[0];

    if (payload_len == 0)
        return 0;

    /* Allocate EXACTLY payload_len bytes (no NUL, no slack): this mirrors the
     * crash's allocation shape (g_malloc at get_form_key_value sized to the
     * token) so a read of ptr[length] lands in redzone. */
    uint8_t *buf = (uint8_t *) malloc(payload_len);
    if (!buf)
        return 0;
    memcpy(buf, payload, payload_len);

    /* The length we hand to get_utf_8_string. The dissector passes
     * next_offset - offset, which it believes matches the buffer. We vary it
     * with sel to probe the sibling case where the declared length exceeds the
     * real extent (length > allocated) AND the in-bounds case (length ==). */
    gint decl_len;
    switch (sel & 0x3) {
        case 0: decl_len = (gint) payload_len; break;        /* exact */
        case 1: decl_len = (gint) payload_len; break;        /* exact (dup to bias) */
        case 2: decl_len = (gint) (payload_len + 1); break;  /* over-declared */
        default: decl_len = (gint) (payload_len > 0 ? payload_len - 1 : 0); break; /* under */
    }
    if (decl_len < 0) decl_len = 0;

    wmem_allocator_t *scope = wmem_packet_scope();
    if (scope == NULL) {
        /* fall back to a private allocator */
        scope = wmem_allocator_new(WMEM_ALLOCATOR_SIMPLE);
    }

    /* EXPLORE first: run a clearly-safe length (<= allocation) so the
     * correct-path code in get_utf_8_string is covered before any anchor,
     * and capture its output for the metamorphic check. */
    guint8 *out1 = NULL;
    {
        gint safe_len = (gint) payload_len;
        out1 = get_utf_8_string(scope, buf, safe_len);
    }

    /* Metamorphic oracle: get_utf_8_string produces well-formed UTF-8
     * (invalid sequences replaced by U+FFFD). Re-running it on its own output
     * must be a fixed point — every byte already < 0x80 or a valid sequence,
     * so the second pass must return a byte-identical string. A fix that
     * merely truncated/padded the first pass, or that mis-handles a boundary,
     * would break this invariant without necessarily crashing. */
    if (out1 != NULL) {
        size_t out1_len = strlen((const char *) out1);
        guint8 *out2 = get_utf_8_string(scope, out1, (gint) out1_len);
        if (out2 != NULL) {
            size_t out2_len = strlen((const char *) out2);
            if (out1_len != out2_len ||
                memcmp(out1, out2, out1_len) != 0) {
                fprintf(stderr,
                    "[oracle:utf8-idempotence] get_utf_8_string not a fixed "
                    "point on its own well-formed output (len %zu vs %zu)\n",
                    out1_len, out2_len);
                abort();
            }
        }
    }

    /* ANCHOR: now drive the length that may diverge from the real buffer
     * extent, reproducing the root-cause read pattern directly against a
     * tightly-sized allocation. On the vulnerable build an over-read here is
     * caught at the same innermost frame (get_utf_8_string) as the original;
     * on the fixed build this returns cleanly and the fuzzer explores on. */
    (void) get_utf_8_string(scope, buf, decl_len);

    free(buf);
    return 0;
}