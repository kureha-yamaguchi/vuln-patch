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

/* H5: drive get_hdr_field through the HDR_RETRY_AFTER_T branch, which calls
 * parse_retry_after() on the same unpadded, non-NUL-terminated buffer. The
 * number-scanning helper reached from the same switch makes the same
 * "a terminator byte exists past end" assumption as parse_content_length.
 *
 * Container built in-harness: a well-formed SIP request first line, then a
 * Via header (so parse_msg's HDR_VIA_F walk finds its via and stops), then a
 * fuzzer-controlled Retry-After header as the FINAL bytes with NO trailing
 * CRLF, so the body scan runs to the very edge of the allocation.
 *
 * The anchor's bytes-to-API mapping (data,size passed straight into the parse
 * buffer) is preserved: the fuzzed tail IS the Retry-After body. We do not
 * NUL-pad; the whole point is the missing terminator.
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialized) {
        ksr_hname_init_index();
        initialized = 1;
    }

    /* Carve the Retry-After body from the fuzz input. Keep it small so the
     * header can end exactly at the buffer boundary. Give the fuzzer the whole
     * byte range for the body (digits, spaces, CR, LF, garbage). */
    size_t body_len = size;
    if (body_len > 64)
        body_len = 64; /* keep per-input work small */

    static const char prefix[] =
        "OPTIONS sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP h\r\n"
        "Retry-After:";

    size_t prefix_len = sizeof(prefix) - 1;
    size_t total = prefix_len + body_len;

    /* Allocate EXACTLY the message length, no NUL terminator, so that the
     * header-body scan reading one byte past `end` is a real heap overflow
     * on the vulnerable build (ASan will see the redzone). */
    char *buf = (char *)malloc(total ? total : 1);
    if (!buf)
        return 0;

    memcpy(buf, prefix, prefix_len);
    if (body_len)
        memcpy(buf + prefix_len, data, body_len);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)total;

    /* parse_msg walks to the first Via and stops (HDR_VIA_F). */
    if (parse_msg(buf, (unsigned int)total, &msg) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE: request the Retry-After header explicitly. This drives
     * parse_headers -> get_hdr_field into the HDR_RETRY_AFTER_T switch arm,
     * reaching parse_retry_after on the unterminated final header -- a
     * number-parse sibling of parse_content_length not previously exercised. */
    parse_headers(&msg, HDR_RETRY_AFTER_F, 0);

    /* Also push EOH to force the full header loop to walk the last field. */
    parse_headers(&msg, HDR_EOH_F, 0);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}