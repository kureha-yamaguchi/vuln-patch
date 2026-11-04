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

#include "../../core/parser/parse_content.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* NEW ROUTE: drive the fuzzed bytes DIRECTLY into parse_content_length,
     * the real public API, instead of only reaching it through the full
     * parse_msg -> parse_headers -> get_hdr_field chain that the existing
     * harnesses exercise. This keeps the PoC bytes-to-API mapping (the raw
     * buffer is the header body) so the seed stays valid, but enters the
     * touched region via a path the fix was not written around. */
    char *buf = (char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    char *end = buf + size;

    /* Call #1: direct invocation over the whole buffer. */
    int length1 = -12345;
    char *r1 = parse_content_length(buf, end, &length1);

    if (r1 != 0) {
        /* ORACLE: on success the returned cursor must lie strictly within
         * the input range (buf, end]. Any correct implementation that reports
         * success must have stopped inside the buffer it was given; a pointer
         * before 'buf' or past 'end' would be an out-of-bounds parse result
         * that no sanitizer necessarily catches if the read happened to land
         * on mapped memory. */
        if (r1 < buf || r1 > end) {
            fprintf(stderr,
                "[oracle:clen-range] returned cursor %p out of input range "
                "[%p, %p]\n", (void *)r1, (void *)buf, (void *)end);
            abort();
        }
        /* ORACLE: a successful content-length parse must yield a parsed
         * number; the project stores non-negative lengths. A negative value
         * here indicates the parser signalled success while leaving the
         * output uninitialised or overflowed. */
        if (length1 < 0) {
            fprintf(stderr,
                "[oracle:clen-value] success but length=%d\n", length1);
            abort();
        }
    }

    /* Call #2: re-enter with a sub-range to exercise the empty/short-buffer
     * boundary that the fix added guards for (buffer>=end, p+1 reads near
     * end). This probes the sibling off-by-one lookahead reads the patch did
     * not fully fence. */
    if (size >= 1) {
        size_t off = (size > 1) ? (data[0] % size) : 0;
        char *sub = buf + off;
        int length2 = -12345;
        char *r2 = parse_content_length(sub, end, &length2);
        if (r2 != 0 && (r2 < sub || r2 > end)) {
            fprintf(stderr,
                "[oracle:clen-subrange] cursor %p out of [%p, %p]\n",
                (void *)r2, (void *)sub, (void *)end);
            abort();
        }

        /* Idempotence-style check: re-parse from the exact point parse #2
         * stopped; if it still claims success it must again stay in range. */
        if (r2 != 0 && r2 < end) {
            int length3 = -12345;
            char *r3 = parse_content_length(r2, end, &length3);
            if (r3 != 0 && (r3 < r2 || r3 > end)) {
                fprintf(stderr,
                    "[oracle:clen-reentry] cursor %p out of [%p, %p]\n",
                    (void *)r3, (void *)r2, (void *)end);
                abort();
            }
        }
    }

    free(buf);

    /* Also keep a full-message route alive so the fuzzer can explore the
     * standard chain from the same seed on the fixed build. */
    {
        sip_msg_t msg = { 0 };
        char *mbuf = (char *)malloc(size);
        if (mbuf) {
            memcpy(mbuf, data, size);
            msg.buf = mbuf;
            msg.len = size;
            if (parse_msg(msg.buf, msg.len, &msg) >= 0) {
                parse_headers(&msg, HDR_EOH_F, 0);
            }
            free_sip_msg(&msg);
            free(mbuf);
        }
    }

    return 0;
}