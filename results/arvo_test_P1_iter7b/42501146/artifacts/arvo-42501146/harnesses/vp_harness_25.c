#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../../core/parser/msg_parser.h"
#include "../../core/parser/hf.h"
#include "../parser/sdp/sdp.h"
#include "../parser/parse_hname2.h"

/* Oracle + new route (H6): re-entrant parse_headers(next=1) over the same
 * unterminated buffer, a call sequence no accepted harness performs, plus a
 * relation check on content_length parsing that no sanitizer performs. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        ksr_hname_init_index();
        inited = 1;
    }

    if (size < 1)
        return 0;

    /* The reference harness passes (data,size) straight to parse_msg, keeping
     * the PoC's bytes-to-API mapping. Do the same so the recorded PoC remains
     * a valid seed, but drive it through a DIFFERENT call sequence. */
    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = (char *)data;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* First pass: request Content-Length. Records msg->unparsed position and
     * whatever content_length value was parsed (if any). */
    int rc1 = parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

    long clen_first = -1;
    char *unparsed_first = msg.unparsed;
    int had_clen_first = (msg.content_length != NULL);
    if (had_clen_first) {
        clen_first = (long)(long)msg.content_length->parsed;
    }

    /* NEW ROUTE (H6): re-entrant header parse with next=1. This re-enters the
     * header loop from msg->unparsed with the CONTENTLENGTH flag cleared,
     * re-walking the final (possibly unterminated) header a second time. This
     * is a call sequence into get_hdr_field->parse_content_length that no
     * accepted harness performs. */
    int rc2 = parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* ORACLE: a re-entrant parse of the SAME immutable buffer must agree with
     * the first parse. If both passes succeeded and both found a
     * Content-Length header, the parsed numeric value must be identical --
     * true of any correct implementation, since the bytes never changed.
     * A fix that merely suppresses the OOB symptom but leaves the second pass
     * returning a different (e.g. uninitialised / garbage) value would be
     * caught here even if it never crashes. */
    if (rc1 >= 0 && rc2 >= 0 && had_clen_first && msg.content_length != NULL) {
        long clen_second = (long)(long)msg.content_length->parsed;
        if (clen_second != clen_first) {
            fprintf(stderr,
                "[oracle:clen-reparse] re-entrant parse disagreed: "
                "first=%ld second=%ld\n", clen_first, clen_second);
            abort();
        }
    }

    /* ORACLE: msg->unparsed must never advance past the end of the buffer,
     * regardless of how the (possibly unterminated) final header was scanned.
     * Any pointer beyond msg->buf+msg->len means a scanner read/returned out
     * of bounds -- a relation no sanitizer directly asserts. */
    {
        char *end = msg.buf + msg.len;
        if (unparsed_first > end || msg.unparsed > end) {
            fprintf(stderr,
                "[oracle:unparsed-oob] msg->unparsed past buffer end "
                "(first=%ld second=%ld buflen=%u)\n",
                (long)(unparsed_first - msg.buf),
                (long)(msg.unparsed - msg.buf),
                msg.len);
            abort();
        }
    }

cleanup:
    free_sip_msg(&msg);
    return 0;
}