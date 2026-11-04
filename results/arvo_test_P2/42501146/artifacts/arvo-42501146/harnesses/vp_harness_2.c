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

#include "../parser/parse_content.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Route 1: direct call into parse_content_length ----
     * This is a sibling entry path into the exact touched function,
     * not reached through parse_msg/parse_headers. We feed the raw
     * fuzzed bytes (same mapping as the reference harness: no length
     * prefix, no re-encoding) as a standalone Content-Length header
     * body buffer. The recorded PoC bytes remain valid because the
     * crash lives inside parse_content_length itself.
     */
    {
        char *buf = (char *)malloc(size);
        if (buf) {
            memcpy(buf, data, size);
            char *end = buf + size;
            int length = -12345;

            char *res = parse_content_length(buf, end, &length);

            /* Oracle: the returned pointer, when non-NULL, must point
             * within [buf, end]. Any libcorrect implementation that
             * successfully parses must leave p inside the buffer it was
             * given; a pointer past end signals an over-read of the kind
             * the fix was meant to prevent. */
            if (res != NULL) {
                if (res < buf || res > end) {
                    fprintf(stderr,
                        "[oracle:clen_oob_ptr] returned %p outside [%p,%p]\n",
                        (void *)res, (void *)buf, (void *)end);
                    abort();
                }
                /* A successful parse must have produced a non-negative
                 * length (the parser only accumulates ascii digits). */
                if (length < 0) {
                    fprintf(stderr,
                        "[oracle:clen_neg_len] success but length=%d\n",
                        length);
                    abort();
                }
            }

            free(buf);
        }
    }

    /* ---- Route 2: full parse path through the public API ----
     * Drive the same bytes through parse_msg so mutations that look
     * like a real SIP message also exercise get_hdr_field ->
     * parse_content_length along the original crash route, and let the
     * fixed build run the whole thing. */
    {
        sip_msg_t msg = { };
        char *mbuf = (char *)malloc(size);
        if (mbuf) {
            memcpy(mbuf, data, size);
            msg.buf = mbuf;
            msg.len = size;

            if (parse_msg(msg.buf, msg.len, &msg) >= 0) {
                /* force content-length and other header parsing */
                parse_headers(&msg, HDR_EOH_F, 0);
            }

            free_sip_msg(&msg);
            free(mbuf);
        }
    }

    return 0;
}