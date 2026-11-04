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

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialized) {
        ksr_hname_init_index();
        initialized = 1;
    }

    /* Need enough bytes to shape a message. */
    if (size < 1)
        return 0;

    /* Work on a private, NON NUL-padded copy so the root-cause under-read
     * (reading one byte past end when the buffer ends inside a
     * Content-Length body) is actually exercised on a tight allocation.
     * We deliberately allocate exactly `size` bytes - no trailing NUL -
     * so parse_content_length's unconditional deref past `end` lands on
     * freshly-sized heap just like the original PoC did. */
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

    /*
     * NEW ROUTE: drive the SAME bytes through a re-entrant parse_headers
     * sequence (H6) that no accepted harness walks:
     *
     *   1. First request a header class OTHER than Content-Length
     *      (CSeq), walking the header loop part-way and leaving
     *      msg->unparsed pointing mid-message.
     *   2. Then re-enter parse_headers with next=1 and HDR_CONTENTLENGTH_F.
     *      next=1 clears the parsed_flag bits and re-walks the final,
     *      possibly-unterminated header from msg->unparsed - a second pass
     *      over the same non-NUL-terminated buffer. A fix that only
     *      hardens the first scan or relies on prior NUL padding can still
     *      under-read here.
     *
     * parse_headers(next=1) is the distinct call this harness contributes.
     */

    /* First pass: steer toward CSeq (never Content-Length). */
    parse_headers(&msg, HDR_CSEQ_F, 0);

    /* Re-entrant second pass: force a fresh walk of Content-Length. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* And once more re-entrant for the full end-of-headers class, so the
     * loop is driven all the way to the final (unterminated) header again
     * through the next=1 path. */
    parse_headers(&msg, HDR_EOH_F, 1);

    /*
     * ORACLE: if a Content-Length header was parsed, its body slice must be
     * fully contained in the message buffer. Any correct implementation
     * that returns a parsed Content-Length pointer must have advanced only
     * within [buf, buf+len]. A body.s/body.len that escapes the buffer is a
     * sign the scanner walked past `end` - the exact root cause under test.
     */
    if (msg.content_length) {
        char *bs = msg.content_length->body.s;
        int   bl = msg.content_length->body.len;
        if (bs) {
            if (bs < msg.buf || bs > msg.buf + msg.len ||
                bl < 0 ||
                bs + bl > msg.buf + msg.len) {
                fprintf(stderr,
                    "[oracle:clen-body-oob] Content-Length body slice "
                    "escapes message buffer (body.s=%p len=%d buf=%p end=%p)\n",
                    (void *)bs, bl, (void *)msg.buf,
                    (void *)(msg.buf + msg.len));
                abort();
            }
        }
    }

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}