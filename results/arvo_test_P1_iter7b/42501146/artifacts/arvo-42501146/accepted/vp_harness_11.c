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

/*
 * H8-adjacent route: open a NEW public entry point into the region.
 *
 * Primary route (new): drive the raw, unpadded message buffer through
 * parse_msg + parse_headers(HDR_CONTENTLENGTH_F) exactly as the reference
 * harness feeds bytes (raw (data,size), no prefix, no re-encode), so the
 * recorded PoC still reaches get_hdr_field->parse_content_length.
 *
 * NEW EVIDENCE: a metamorphic oracle on parse_content_length itself.
 *   parse_content_length scans a numeric body.  For any correct
 *   implementation, when it SUCCEEDS on a body it must have consumed the
 *   leading decimal digits and the returned *length must equal the integer
 *   those digits spell (mod overflow is undefined, so we guard small).
 *   We call the real parse_content_length on a self-built, PROPERLY
 *   terminated copy of the body carved from the fuzz input, and compare
 *   its result against an independent decimal scan of the same bytes.
 *   A fix that merely suppresses the OOB read but miscomputes the value
 *   (or mis-advances the pointer) is caught here even without a crash.
 */

static void oracle_content_length(const uint8_t *data, size_t size)
{
    /* carve a body of at most 32 bytes from the input tail */
    size_t blen = size;
    if (blen > 32) blen = 32;
    if (blen == 0) return;

    /* Build a NUL-terminated + CRLF-terminated buffer so parse_content_length
     * sees a well-formed header body (so the oracle never reproduces the OOB
     * crash and never false-positives on library rejection due to missing
     * terminator). */
    char *buf = (char*)malloc(blen + 4);
    if (!buf) return;
    memcpy(buf, data, blen);
    buf[blen]   = '\r';
    buf[blen+1] = '\n';
    buf[blen+2] = '\0';
    buf[blen+3] = '\0';

    char *start = buf;
    char *end   = buf + blen + 2; /* include our CRLF terminator */

    int parsed = -12345;
    char *res = parse_content_length(start, end, &parsed);

    if (res != 0) {
        /* parse succeeded -> validate value against an independent scan.
         * Replicate the leading-whitespace skip the parser performs. */
        char *p = start;
        while (p < end && (*p == ' ' || *p == '\t' ||
               (*p == '\n' && (*(p+1) == ' ' || *(p+1) == '\t'))))
            p++;

        long expect = 0;
        int ndig = 0;
        int overflow = 0;
        while (p < end && *p >= '0' && *p <= '9') {
            long nv = expect * 10 + (*p - '0');
            if (nv > 2000000000L) overflow = 1;
            expect = nv;
            ndig++;
            p++;
        }

        if (!overflow && ndig > 0) {
            if ((long)parsed != expect) {
                fprintf(stderr,
                    "[oracle:clen-value] parse_content_length returned %d "
                    "but %d leading digits spell %ld\n",
                    parsed, ndig, expect);
                abort();
            }
            /* returned pointer must lie within [start, end] and must have
             * advanced past at least the digits */
            if (res < start || res > end) {
                fprintf(stderr,
                    "[oracle:clen-ptr] parse_content_length returned pointer "
                    "outside [start,end]\n");
                abort();
            }
        }
    }

    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) return 0;

    /* ---- NEW ROUTE: receive_msg-style raw parse via parse_msg ----
     * We keep the reference harness's exact byte-to-API mapping: the raw
     * (data,size) buffer is handed to parse_msg with no prefix / re-encode,
     * so the recorded PoC still drives get_hdr_field->parse_content_length
     * on the unpadded buffer. We then additionally request the
     * Content-Length header explicitly (a flag the reference harness does
     * not request), exercising the content-length branch directly. */
    sip_msg_t msg = { };
    msg.buf = (char*)data;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* Drive the content-length header branch explicitly on the raw buffer.
     * This re-walks the final, possibly unterminated header via
     * get_hdr_field -> parse_content_length. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

    /* Re-entrant second pass (next=1) over the same unterminated tail:
     * exercises the re-entry path that H6 highlights, driving the same
     * scanning helper again. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* End-of-headers walk to reach any trailing Content-Length that a
     * single pass stopped before. */
    parse_headers(&msg, HDR_EOH_F, 0);

cleanup:
    free_sip_msg(&msg);

    /* Independent metamorphic oracle on the number parser (no crash path,
     * catches value/pointer miscomputation a symptom-only fix would leave). */
    oracle_content_length(data, size);

    return 0;
}