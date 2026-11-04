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

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping so the recorded PoC
     * remains a valid seed: feed (data,size) straight into parse_msg. */
    char *buf = (char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    sip_msg_t orig = { 0 };
    orig.buf = buf;
    orig.len = size;

    if (parse_msg(orig.buf, orig.len, &orig) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE: re-entrant header parse with next=1. This drives the same
     * parsed state back through parse_headers -> get_hdr_field ->
     * parse_content_length along the "next" re-parse path that the accepted
     * harnesses do not exercise. */
    parse_headers(&orig, HDR_CONTENTLENGTH_F, 1);
    parse_headers(&orig, HDR_EOH_F, 1);

    /* METAMORPHIC / direct-API oracle on the touched function.
     * We locate the Content-Length header body (if parsed) and feed its raw
     * bytes directly to parse_content_length twice. A correct implementation
     * is deterministic: both calls must agree on success/failure, on the
     * returned end pointer, and on the parsed length value. A fix that
     * introduced path-dependent inconsistency would be caught here. */
    if (orig.content_length && orig.content_length->body.s
            && orig.content_length->body.len > 0) {
        char *hb = orig.content_length->body.s;
        int hblen = orig.content_length->body.len;

        /* Build an independent NUL-free copy terminated by the same bytes the
         * original header had (do not assume NUL termination). */
        char *copy = (char *)malloc((size_t)hblen);
        if (copy) {
            memcpy(copy, hb, (size_t)hblen);
            char *cend = copy + hblen;

            int len1 = -123456, len2 = -123456;
            char *r1 = parse_content_length(copy, cend, &len1);
            char *r2 = parse_content_length(copy, cend, &len2);

            int ok1 = (r1 != 0);
            int ok2 = (r2 != 0);

            if (ok1 != ok2) {
                fprintf(stderr,
                    "[oracle:cl-determinism] parse_content_length success "
                    "mismatch: %d vs %d\n", ok1, ok2);
                abort();
            }
            if (ok1 && ok2) {
                if (r1 != r2) {
                    fprintf(stderr,
                        "[oracle:cl-endptr] parse_content_length returned "
                        "different end pointers: %p vs %p\n",
                        (void *)r1, (void *)r2);
                    abort();
                }
                if (len1 != len2) {
                    fprintf(stderr,
                        "[oracle:cl-value] parse_content_length returned "
                        "different lengths: %d vs %d\n", len1, len2);
                    abort();
                }
                if (r1 < copy || r1 > cend) {
                    fprintf(stderr,
                        "[oracle:cl-bounds] parse_content_length returned "
                        "out-of-range pointer: %p not in [%p,%p]\n",
                        (void *)r1, (void *)copy, (void *)cend);
                    abort();
                }
            }
            free(copy);
        }
    }

cleanup:
    free_sip_msg(&orig);
    free(buf);
    return 0;
}