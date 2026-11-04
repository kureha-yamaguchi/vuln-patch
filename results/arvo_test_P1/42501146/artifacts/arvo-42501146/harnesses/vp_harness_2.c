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

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: the raw buffer
     * is handed to parse_msg unchanged, so the recorded PoC stays valid. */
    sip_msg_t msg = { };
    msg.buf = (char*)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE: request the full header set (HDR_EOH_F) rather than the
     * reference harness's early-stopping HDR_TO_F. This forces parse_headers
     * to walk every header field to end-of-headers, driving get_hdr_field ->
     * parse_content_length along a different flag/stop path. */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* Re-enter with next=1 and a fresh Content-Length flag request: this
     * exercises the re-entrant/next parsing path of parse_headers that the
     * reference harness never takes, re-driving the same bytes through the
     * HDR_CONTENTLENGTH_T branch of get_hdr_field. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* Metamorphic oracle on parse_content_length's numeric result.
     * If the parser accepted a Content-Length header, its parsed value is
     * stored in msg.content_length->parsed. A correct implementation must
     * produce the same non-negative integer when the identical body bytes
     * are re-parsed. We recompute the value by a trivial decimal scan over
     * the recorded body and compare: any disagreement means the library
     * either mis-read the body length or read bytes it should not have. */
    if (msg.content_length != NULL
            && msg.content_length->type == HDR_CONTENTLENGTH_T
            && msg.content_length->body.s != NULL
            && msg.content_length->body.len > 0) {

        long parsed = (long)(msg.content_length->parsed);

        /* Independent decimal scan over the exact body the parser reported.
         * Only assert when the body is a clean, in-range decimal number so
         * we never flag inputs the library legitimately treated differently
         * (leading/trailing whitespace, line folding, etc. are skipped). */
        const char *b = msg.content_length->body.s;
        int blen = msg.content_length->body.len;

        /* Verify the body pointer+len stays inside the original buffer.
         * This is a bounds relation any correct implementation must honor:
         * body.s and body.s+body.len must lie within [buf, buf+len]. */
        if (b < msg.buf || (b + blen) > (msg.buf + msg.len)) {
            fprintf(stderr,
                "[oracle:cl-body-oob] content_length body [%p,+%d] escapes "
                "message buffer [%p,+%u]\n",
                (void*)b, blen, (void*)msg.buf, (unsigned)msg.len);
            abort();
        }

        /* Trim leading spaces/tabs only (no folding) for a conservative
         * recompute; bail out if we see anything that would make our
         * simple model diverge from the real grammar. */
        int i = 0;
        while (i < blen && (b[i] == ' ' || b[i] == '\t'))
            i++;

        int start = i;
        long recomputed = 0;
        int overflow = 0;
        while (i < blen && b[i] >= '0' && b[i] <= '9') {
            recomputed = recomputed * 10 + (b[i] - '0');
            if (recomputed > 0x7fffffffL) { overflow = 1; break; }
            i++;
        }

        int ndigits = i - start;

        /* Only the trailing part should be whitespace / CR / LF. */
        int clean_tail = 1;
        while (i < blen) {
            char c = b[i];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                clean_tail = 0;
                break;
            }
            i++;
        }

        if (!overflow && ndigits > 0 && clean_tail) {
            if (parsed != recomputed) {
                fprintf(stderr,
                    "[oracle:cl-value] parse_content_length value %ld "
                    "disagrees with independent recompute %ld for body "
                    "\"%.*s\"\n",
                    parsed, recomputed, blen, b);
                abort();
            }
        }
    }

cleanup:
    free_sip_msg(&msg);
    return 0;
}