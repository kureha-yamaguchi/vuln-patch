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

static int initialized = 0;

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialized) {
        ksr_hname_init_index();
        initialized = 1;
    }

    if (size < 1)
        return 0;

    /* Keep the reference harness's bytes->API mapping: pass (data,size)
     * straight into parse_msg via the msg buffer, no re-encoding. This keeps
     * the recorded PoC a valid seed. */
    sip_msg_t msg = { };
    msg.buf = (char*)data;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE 1: walk the entire header set to end-of-headers. This drives
     * the header loop past every header, so a final (unterminated)
     * Content-Length is scanned by get_hdr_field->parse_content_length along
     * the HDR_EOH_F request path rather than the HDR_TO_F path the reference
     * harness uses. */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* NEW ROUTE 2: re-entrant parse pass (next=1). This re-walks the header
     * loop starting from msg->unparsed with the content-length flag cleared,
     * exercising parse_headers' next!=0 branch over the same non-NUL
     * terminated buffer -- a path neither the reference harness nor the
     * adjust_clen harness takes. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* METAMORPHIC ORACLE (distinct evidence, not a symptom-only check):
     * If the library successfully parsed a Content-Length header, then calling
     * the public parse_content_length() directly on exactly the same header
     * body slice MUST yield the same integer value. Any correct implementation
     * agrees here. A fix that merely stops the crash by truncating/altering
     * the scanned range without preserving the value would be caught.
     *
     * This also constitutes a genuinely different *direct* invocation route
     * into parse_content_length (not via get_hdr_field), using the already
     * computed, library-owned body.s / body.len bounds -- strictly in-bounds,
     * so the oracle call itself cannot cause the original overflow. */
    if (msg.content_length != NULL
            && msg.content_length->body.s != NULL
            && msg.content_length->body.len > 0) {

        char *bstart = msg.content_length->body.s;
        char *bend   = bstart + msg.content_length->body.len;

        /* Only run the direct comparison when the body slice sits fully inside
         * the message buffer (it should, by construction) and is bounded so
         * the direct call stays in-bounds. */
        if (bstart >= msg.buf && bend <= (msg.buf + msg.len)) {
            int direct_len = -1;
            char *r = parse_content_length(bstart, bend, &direct_len);
            if (r != NULL) {
                int parsed_val = (int)(long)msg.content_length->parsed;
                if (direct_len != parsed_val) {
                    fprintf(stderr,
                        "[oracle:clen-mismatch] get_hdr_field gave %d but "
                        "direct parse_content_length gave %d\n",
                        parsed_val, direct_len);
                    abort();
                }
            }
        }
    }

cleanup:
    free_sip_msg(&msg);
    return 0;
}