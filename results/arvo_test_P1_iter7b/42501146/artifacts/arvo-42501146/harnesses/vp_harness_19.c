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

/* Route for this harness:
 *   LLVMFuzzerTestOneInput
 *     -> parse_msg (anchor, same bytes->API mapping as reference)
 *     -> parse_headers(HDR_CONTENTLENGTH_F, 0)   [first pass, reaches parse_content_length]
 *     -> parse_headers(HDR_CONTENTLENGTH_F, 1)   [RE-ENTRANT pass, next=1; H6-style second walk]
 *   plus a metamorphic ORACLE no sanitizer performs:
 *     the parsed Content-Length value must be stable across a re-entrant
 *     re-parse of the SAME unterminated final header. A fix that only
 *     suppresses the OOB symptom but mis-advances the parse pointer, or
 *     that yields a different value on the second walk of the same bytes,
 *     violates idempotence of header parsing on identical input.
 */

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!inited) {
        ksr_hname_init_index();
        inited = 1;
    }
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping verbatim:
     * the message buffer IS (data,size), no copy, no NUL padding --
     * this is what makes the unterminated-final-header PoC a valid seed
     * and what exposes the "terminator exists past end" assumption. */
    sip_msg_t msg = { };
    msg.buf = (char *)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        free_sip_msg(&msg);
        return 0;
    }

    /* First pass: drive directly to Content-Length -> parse_content_length,
     * the same site the PoC hits but requested explicitly here. */
    if (parse_headers(&msg, HDR_CONTENTLENGTH_F, 0) == -1) {
        free_sip_msg(&msg);
        return 0;
    }

    int have_first = 0;
    long clen_first = 0;
    if (msg.content_length != 0) {
        have_first = 1;
        clen_first = (long)(long)msg.content_length->parsed;
    }

    /* Re-entrant second pass over the SAME buffer (next=1). This re-walks
     * the final, possibly unterminated Content-Length header (H6 flavour)
     * through a call ordering the generic reference harness never performs. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    int have_second = 0;
    long clen_second = 0;
    if (msg.content_length != 0) {
        have_second = 1;
        clen_second = (long)(long)msg.content_length->parsed;
    }

    /* Metamorphic oracle: parsing the identical Content-Length header twice
     * must agree. Any correct implementation is idempotent here. */
    if (have_first && have_second && clen_first != clen_second) {
        fprintf(stderr,
            "[oracle:clen-reparse] Content-Length changed across re-entrant "
            "parse: first=%ld second=%ld\n", clen_first, clen_second);
        abort();
    }

    /* A parsed Content-Length must be non-negative; a negative value means
     * the number scan over the final header body overran or mis-signed. */
    if (have_first && clen_first < 0) {
        fprintf(stderr,
            "[oracle:clen-negative] negative Content-Length parsed: %ld\n",
            clen_first);
        abort();
    }

    free_sip_msg(&msg);
    return 0;
}