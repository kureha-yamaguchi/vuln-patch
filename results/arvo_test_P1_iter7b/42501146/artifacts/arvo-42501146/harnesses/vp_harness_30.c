#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

/* H5: drive get_hdr_field -> parse_retry_after on an unterminated
 * 'Retry-After:' header that is the final field in the buffer.
 *
 * The root cause is that the numeric body scanners reached from
 * get_hdr_field's switch (parse_content_length and its sibling
 * parse_retry_after) assume at least one readable byte exists past
 * `end`.  We build a SIP request whose last header is a Retry-After
 * field with no trailing CRLF, so the body scan reaches the end of a
 * non-NUL-terminated heap buffer.  The fuzzer mutates the numeric and
 * trailing bytes carved from (data, size).
 *
 * New route into the region vs. the existing set: this harness exercises
 * parse_retry_after (HDR_RETRY_AFTER_T branch of get_hdr_field) rather
 * than parse_content_length.  Both callers reach the same
 * end-of-buffer-under-read class.
 */

static int initialized = 0;

/* Metamorphic / defensive oracle: parse_retry_after must never advance
 * its returned pointer past `end`.  Any correct implementation keeps the
 * result within [buf, end].  We can only check this where we hold the
 * library's own pointers, so we call parse_retry_after directly on a
 * NUL-guarded copy and verify the invariant. */
static void retry_after_oracle(const char *body, size_t bodylen)
{
    /* copy with an extra guard byte so the direct call itself is safe,
     * then verify the library stays within [start,end). */
    char *buf = (char *)malloc(bodylen + 1);
    if (!buf)
        return;
    memcpy(buf, body, bodylen);
    buf[bodylen] = '\0';

    unsigned after = 0;
    int err = 0;
    char *end = buf + bodylen;
    char *res = parse_retry_after(buf, end, &after, &err);
    if (!err && res) {
        if (res < buf || res > end) {
            fprintf(stderr,
                "[oracle:retry_after_bounds] parsed pointer escaped buffer "
                "(res=%p buf=%p end=%p)\n",
                (void *)res, (void *)buf, (void *)end);
            free(buf);
            abort();
        }
    }
    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized) {
        ksr_hname_init_index();
        initialized = 1;
    }

    /* Carve a numeric/trailing body from the fuzz bytes.  Keep the whole
     * range available to the fuzzer; do not clamp to "safe" values. */
    const char *prefix =
        "OPTIONS sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP a\r\n"
        "Retry-After:";

    size_t prefixlen = strlen(prefix);

    /* The attacker-controlled tail becomes the Retry-After body; we splice
     * the fuzz bytes directly after "Retry-After:" and deliberately emit
     * NO trailing CRLF, so the message ends inside the header body. */
    size_t bodylen = size;        /* use all fuzz bytes as the body */
    size_t total = prefixlen + bodylen;

    if (total == 0)
        return 0;

    /* Build the message in a heap buffer that is NOT NUL-terminated past
     * `len`, matching how raw network buffers reach parse_msg.  We allocate
     * exactly `total` bytes so ASAN flags any read of the byte at `end`. */
    char *buf = (char *)malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, prefix, prefixlen);
    if (bodylen)
        memcpy(buf + prefixlen, data, bodylen);

    /* Direct sibling-scanner oracle on the carved body before the parse,
     * so the fixed build still exercises this route end-to-end. */
    retry_after_oracle(buf + prefixlen, bodylen);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)total;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* Drive the full header loop so get_hdr_field classifies and parses the
     * Retry-After field (HDR_RETRY_AFTER_T -> parse_retry_after). */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* Re-entrant pass over the same unterminated final header. */
    parse_headers(&msg, HDR_EOH_F, 1);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}