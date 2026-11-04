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

    /* Keep the reference harness's bytes-to-API mapping: the raw buffer is
     * passed to parse_msg exactly as-is so the recorded PoC remains valid.
     * Copy into a mutable, NUL-terminated buffer (parse_msg writes into buf
     * during parsing and some code paths expect NUL termination). */
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* New route into the touched region: force a RE-PARSE of the
     * Content-Length header via parse_headers with next=1. This re-walks
     * get_hdr_field -> parse_content_length over the same buffer along a
     * path the reference harness never takes (it only uses next=0). */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* Also re-drive the whole header set in a different flag order so the
     * header loop re-enters get_hdr_field for every field, exercising the
     * end-of-buffer boundary logic that the fix touched. */
    parse_headers(&msg, HDR_EOH_F, 1);

    /* Metamorphic oracle on parse_content_length: if a Content-Length header
     * parsed successfully, re-parsing the exact same slice must yield the
     * same numeric value and the same return pointer. Any correct
     * implementation is deterministic on identical bytes; a disagreement
     * means the boundary handling diverges on re-entry. */
    if (msg.content_length && msg.content_length->body.s) {
        char *b = msg.content_length->body.s;
        char *e = b + msg.content_length->body.len;
        char *bufend = msg.buf + msg.len;
        if (e <= bufend && b < e) {
            int v1 = -1, v2 = -2;
            char *r1 = parse_content_length(b, e, &v1);
            char *r2 = parse_content_length(b, e, &v2);
            if (r1 && r2) {
                if (v1 != v2 || r1 != r2) {
                    fprintf(stderr,
                        "[oracle:cl-determinism] parse_content_length "
                        "non-deterministic: v1=%d v2=%d r1=%p r2=%p\n",
                        v1, v2, (void*)r1, (void*)r2);
                    abort();
                }
            } else if ((r1 == 0) != (r2 == 0)) {
                fprintf(stderr,
                    "[oracle:cl-determinism] parse_content_length "
                    "disagreed on success for identical input\n");
                abort();
            }
        }
    }

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}