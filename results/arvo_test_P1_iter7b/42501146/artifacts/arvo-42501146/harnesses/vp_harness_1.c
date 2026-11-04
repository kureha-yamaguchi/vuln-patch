#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* H2: patch_content_length route.
 *
 * The mangler module's patch_content_length(msg, newValue) is a second
 * public-reachable caller that drives parse_headers(HDR_CONTENTLENGTH_F, 0)
 * -> get_hdr_field -> parse_content_length over the same, non-NUL-terminated
 * msg->buf. If the Content-Length header is the final, unterminated header in
 * the message, parse_content_length reads one byte past the heap allocation.
 *
 * To force the exact same under-read semantics as the PoC (a buffer that is
 * NOT NUL-padded and ends inside a Content-Length body), we copy the fuzz
 * bytes into a tight heap allocation sized exactly to the message length, so
 * ASan places a redzone immediately after the last byte.
 *
 * We do not link the mangler module here (it needs a full server runtime), so
 * we replicate ONLY patch_content_length's reach-into-the-region behaviour:
 * the parse_headers(HDR_CONTENTLENGTH_F, 0) call on an unparsed message whose
 * last header is Content-Length. That is the precise library code path
 * patch_content_length exercises before it touches any mangler-private state.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        ksr_hname_init_index();
        g_init = 1;
    }

    if (size == 0)
        return 0;

    /* Tight, exactly-sized allocation: no NUL terminator, redzone right after
     * the final byte — exactly the unpadded-buffer condition the root cause
     * requires. We let the fuzzer control every byte, including the trailing
     * Content-Length body (the controlling field named in the brief). */
    char *buf = (char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* This is the core of patch_content_length's reach into the region:
     * request the Content-Length header to be parsed on the live msg buffer.
     * If the Content-Length header is the last, unterminated field, this walks
     * get_hdr_field -> parse_content_length over the unpadded buffer. */
    if (msg.content_length == NULL) {
        parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);
    }

    /* Re-entrant pass variant: force a second parse of Content-Length from the
     * unparsed pointer (next=1) to probe the same final-header scan again. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}