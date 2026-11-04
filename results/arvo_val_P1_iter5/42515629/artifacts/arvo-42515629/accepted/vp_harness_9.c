#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>
#include <wsutil/privileges.h>

/* tvb_get_utf_8_string is static in tvbuff.c; its public dispatcher is
 * tvb_get_string_enc(..., ENC_UTF_8|ENC_NA). That routes to the same
 * get_utf_8_string() core (the H5 wrapper path). We drive an
 * attacker-controlled 'length' larger than the real backing buffer so the
 * stated assumption (length <= available bytes) is violated. */
extern guint8 *tvb_get_string_enc(wmem_allocator_t *scope, tvbuff_t *tvb,
                                  const gint offset, const gint length,
                                  const guint encoding);

#ifndef ENC_UTF_8
#define ENC_UTF_8 0x00000002
#endif
#ifndef ENC_NA
#define ENC_NA    0x00000000
#endif

static int initialized = 0;

static void
ensure_init(void)
{
    if (initialized)
        return;
    initialized = 1;

    init_process_policies();
    /* Minimal epan init: we only need wmem/tvbuff machinery, which is
     * brought up by epan_init. Pass NULLs for the parts we don't drive. */
    epan_init(NULL, NULL, FALSE);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    /* Need at least a few header bytes to carve the controlling field. */
    if (size < 4)
        return 0;

    /*
     * Carve the controlling field explicitly and give libFuzzer the whole
     * range: the "declared string length" that H5 says a dissector would
     * copy out of a packet-supplied length field. We deliberately do NOT
     * clamp it to the real buffer size -- that mismatch is the bug.
     *
     * Field layout we invent for this variant's container:
     *   [0..1]  declared UTF-8 string length (big-endian, 16 bit)
     *   [2]     backing-buffer size selector (how many real bytes exist)
     *   [3]     start offset into the backing buffer
     *   [4..]   payload bytes (the actual captured data)
     */
    guint16 declared_len = (guint16)((data[0] << 8) | data[1]);
    guint8  backing_sel  = data[2];
    guint8  start_off    = data[3];

    const uint8_t *payload = data + 4;
    size_t payload_avail = size - 4;

    /* Real backing buffer: use a size derived from the fuzzer but bounded
     * by what we actually have, so tvb_new_real_data() describes a buffer
     * that genuinely exists (no lying to the tvb layer about the backing
     * allocation itself -- the lie is in the *length* we pass below). */
    guint real_len = (guint)(backing_sel % (payload_avail + 1));
    if (real_len == 0 && payload_avail > 0)
        real_len = (guint)payload_avail;

    /* Copy payload into an exact-sized heap buffer so ASAN can see the
     * real bounds of the backing store precisely. */
    guint8 *backing = (guint8 *)g_malloc(real_len ? real_len : 1);
    if (real_len)
        memcpy(backing, payload, real_len);

    tvbuff_t *tvb = tvb_new_real_data(backing, real_len, real_len);
    if (tvb == NULL) {
        g_free(backing);
        return 0;
    }

    /* Offset into the tvb, bounded so it is a valid starting point. */
    gint offset = (real_len > 0) ? (gint)(start_off % real_len) : 0;

    /*
     * ROUTE / ANCHOR: call the public string-extraction API with a
     * length taken straight from the fuzzer. This is exactly how an
     * under-fuzzed dissector that trusts a packet-carried length field
     * reaches get_utf_8_string via the tvb_get_utf_8_string path. The
     * declared length can exceed (real_len - offset), violating the
     * assumption the crash frame makes.
     *
     * We first drive a conservative, in-bounds call (new real work on the
     * fixed build), then the attacker-controlled call that stresses H5.
     */
    {
        /* 1) A benign, in-bounds extraction: exercises the same core with
         *    a length that respects the buffer -- gives the fuzzer a
         *    stable baseline branch to mutate away from. */
        gint safe_len = (gint)real_len - offset;
        if (safe_len < 0)
            safe_len = 0;
        guint8 *s1 = tvb_get_string_enc(NULL, tvb, offset, safe_len,
                                        ENC_UTF_8 | ENC_NA);

        /* Metamorphic/invariant oracle: a correct UTF-8 extractor of a
         * zero-length span must return a non-NULL, empty (NUL-first)
         * string. If it does not, something is wrong independent of any
         * sanitizer signal. */
        if (safe_len == 0 && s1 != NULL && s1[0] != '\0') {
            fprintf(stderr,
                "[oracle:utf8-empty] zero-length extraction produced "
                "non-empty string (first byte 0x%02x)\n", s1[0]);
            abort();
        }
        if (s1)
            wmem_free(NULL, s1);
    }

    /* 2) The sibling-probing call: attacker-controlled declared_len that
     *    the fuzzer fully owns and that we intentionally do NOT clamp to
     *    the backing buffer. This drives get_utf_8_string with
     *    length > available bytes -- the H5 overread condition. */
    {
        gint len = (gint)declared_len;
        guint8 *s2 = tvb_get_string_enc(NULL, tvb, offset, len,
                                        ENC_UTF_8 | ENC_NA);
        if (s2)
            wmem_free(NULL, s2);
    }

    tvb_free(tvb);
    g_free(backing);

    return 0;
}