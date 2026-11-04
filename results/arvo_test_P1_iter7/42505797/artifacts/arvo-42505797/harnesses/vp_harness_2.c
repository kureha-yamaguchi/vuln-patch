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
#include "../parser/sdp/sdp_helpr_funcs.h"

/* region helpers reached only via extract_body in the call graph */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t msg = { };

    /* Keep the reference harness's bytes->API mapping: parse_msg over (data,size).
     * The recorded PoC is a raw SIP-ish message; parse_msg over it builds the
     * buffer the SDP code later slices. */
    msg.buf = (char*)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE (H3): replicate extract_body -> find_sdp_line_delimiter.
     * extract_body hands a non-NUL-terminated body slice plus a boundary
     * delimiter straight into find_sdp_line_delimiter.  We reconstruct that
     * exact slice from the parsed message using the public core carving
     * functions (parse_content_type_hdr / get_body / get_mixed_part_delimiter)
     * and then drive the delimiter scanner directly over the raw buffer slice,
     * which is the under-fuzzed call site named in the H3 hypothesis.
     *
     * These functions (parse_content_type_hdr, get_body,
     * get_mixed_part_delimiter, find_sdp_line_delimiter,
     * find_next_sdp_line_delimiter) are NOT exercised along the accepted
     * harness's parse_sdp-only route for this slice construction. */

    int mime = parse_content_type_hdr(&msg);
    if (mime > 0 && msg.content_type != NULL) {
        str body;
        body.s = get_body(&msg);
        if (body.s != NULL) {
            body.len = msg.len - (int)(body.s - msg.buf);
            if (body.len > 0) {
                str mp_delimiter;
                if (get_mixed_part_delimiter(&(msg.content_type->body),
                            &mp_delimiter) > 0) {
                    char *bodylimit = body.s + body.len;

                    /* Direct drive of the delimiter scanner over the raw,
                     * non-NUL-terminated message-buffer slice, mirroring the
                     * extract_body call path.  The terminal truncated '--'
                     * boundary in the PoC-shaped body reaches the unbounded
                     * strncmp(cp1+2, delimiter.s, delimiter.len) here. */
                    char *d1 = find_sdp_line_delimiter(body.s, bodylimit,
                            mp_delimiter);
                    if (d1 != NULL && d1 < bodylimit) {
                        /* H1-adjacent deeper iteration: the sibling scanner
                         * carries the identical unbounded compare. */
                        (void)find_next_sdp_line_delimiter(d1, bodylimit,
                                mp_delimiter, bodylimit);
                    }
                }
            }
        }
    }

    /* Now also take the anchored route so a boundary-ending body is explored
     * through parse_sdp as well (runs on the fixed build after the direct
     * scan above returns cleanly). */
    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}