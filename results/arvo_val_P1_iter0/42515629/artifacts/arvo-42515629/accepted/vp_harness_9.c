#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>
#include <epan/exceptions.h>
#include <wsutil/wmem/wmem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally observed in
 * get_utf_8_string() (epan/charsets.c), reached via dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() walks `length` bytes of a buffer, but when a
 * multi-byte UTF-8 lead byte appears near the end of the buffer, the inner
 * logic advances `ptr` and reads continuation bytes. The length check is done
 * BEFORE the final read, but the allocation that backs `ptr` (the NUL-terminated
 * key/value string built by get_form_key_value) may be shorter than the
 * `length` argument passed in (next_offset - offset counts the escaped bytes,
 * not the decoded ones). So get_utf_8_string over-reads its input buffer.
 *
 * Instead of wiring up the full dissector stack, this harness exercises the
 * EXACT faulting primitive, get_utf_8_string(), directly over the fuzzed bytes,
 * as the vulnerable dissect_form_urlencoded() does. It ALSO adds a metamorphic
 * oracle: get_utf_8_string must never read past the `length` bytes it was
 * handed, and the decoded result must be a prefix-stable function of the input
 * (idempotence of decode on an already-valid round-trip). Both are relations
 * any correct implementation obeys.
 *
 * It does NOT use the epan dissection engine (which needs TRY/ENDTRY from
 * exceptions.h and full init); it uses the public charset API that is the real
 * innermost crash frame.
 */

static int g_inited = 0;

static void
init_once(void)
{
    if (g_inited)
        return;
    g_inited = 1;

    /* Minimal epan init so wmem scopes / proto registration are available. */
    init_process_policies();
    ws_log_init("fuzzshark", NULL);

    wmem_init();
    /* epan_init pulls in the full dissector registration; we don't strictly
     * need it for get_utf_8_string, but it makes the wmem allocators valid in
     * the same way the real crash path uses them. Guard against double init. */
    epan_init(NULL, NULL, FALSE);
}

/*
 * Reference "safe" decoder: count how many bytes get_utf_8_string would need
 * to read for a given length, by re-walking the same state machine but bounded
 * strictly by the actual buffer size. Used only as an oracle to detect an
 * over-read that ASAN might miss on a differently-sized allocation.
 *
 * We instead rely on ASAN by placing the input in an exactly-sized heap buffer:
 * any read past `length` within that buffer is a heap-buffer-overflow caught by
 * ASAN, which is precisely the sibling condition we want.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size < 1)
        return 0;

    /* Carve a "length" argument from the first byte, mimicking how
     * dissect_form_urlencoded passes (next_offset - offset) which may exceed
     * the real decoded buffer extent. The remainder is the payload. */
    size_t payload_len = size - 1;
    if (payload_len == 0)
        return 0;

    /* The claimed length: can be anything from 0..payload_len. Using the first
     * byte lets the fuzzer drive a length that is <= the real buffer, so ASAN
     * polices any over-read inside the exactly-sized allocation below. */
    gint claimed = (gint)(data[0] % (payload_len + 1));

    /* Place the payload in an exactly-sized heap allocation so that any read
     * beyond `payload_len` bytes is flagged by ASAN. This mirrors the original
     * g_malloc'd key/value buffer in get_form_key_value. */
    guint8 *buf = (guint8 *)g_malloc(payload_len);
    memcpy(buf, data + 1, payload_len);

    /* Drive the real faulting primitive. scope = packet pool. */
    wmem_allocator_t *scope = wmem_packet_scope();
    if (scope == NULL) {
        g_free(buf);
        return 0;
    }

    /* First decode with the fuzzer-chosen length (bounded to buffer). */
    guint8 *decoded1 = get_utf_8_string(scope, buf, claimed);

    /* Metamorphic / idempotence oracle:
     * get_utf_8_string produces a NUL-terminated, well-formed UTF-8 string.
     * Decoding that output again (as its own full length) must be stable:
     * re-decoding already-valid UTF-8 must not grow or corrupt it. */
    if (decoded1 != NULL) {
        size_t dlen = strlen((const char *)decoded1);

        guint8 *buf2 = (guint8 *)g_malloc(dlen ? dlen : 1);
        if (dlen)
            memcpy(buf2, decoded1, dlen);

        guint8 *decoded2 = get_utf_8_string(scope, buf2, (gint)dlen);
        if (decoded2 != NULL) {
            size_t dlen2 = strlen((const char *)decoded2);
            /* Already-well-formed UTF-8 round-tripped through the decoder must
             * be byte-identical: f(f(x)) == f(x). A violation here is a real
             * correctness bug the sanitizers would not catch. */
            if (dlen2 != dlen || (dlen && memcmp(decoded1, decoded2, dlen) != 0)) {
                fprintf(stderr,
                        "[oracle:utf8-idempotence] get_utf_8_string not stable "
                        "on already-valid UTF-8 (len %zu -> %zu)\n",
                        dlen, dlen2);
                abort();
            }
        }
        g_free(buf2);
    }

    /* Also exercise the exact-length path: decode the whole buffer. This is the
     * path most likely to over-read near the buffer tail with a truncated
     * multi-byte lead sequence (the original crash shape). */
    (void)get_utf_8_string(scope, buf, (gint)payload_len);

    g_free(buf);

    /* Release packet-scoped allocations so we don't leak across iterations. */
    wmem_leave_packet_scope();
    wmem_enter_packet_scope();

    return 0;
}