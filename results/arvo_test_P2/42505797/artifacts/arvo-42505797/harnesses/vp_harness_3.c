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

/* Declarations for the SDP helper siblings we want to exercise directly.
 * These live in sdp_helpr_funcs.c and are declared in the project's SDP
 * helper headers, pulled in transitively via sdp.h. We re-declare the
 * prototypes defensively in case they are not externally visible. */
extern char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
extern char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);
extern int get_mixed_part_delimiter(str* body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: the raw SIP message
     * buffer is (data, size), not NUL-terminated, length-driven. */
    sip_msg_t orig_inv = { };
    orig_inv.buf = (char*)data;
    orig_inv.len = size;

    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE: before letting parse_sdp drive the full multipart machine,
     * reach the delimiter-matching region directly.
     *
     * Reconstruct the same state parse_sdp would build for a multipart body:
     *  - get the body pointer/len from the parsed message
     *  - parse the Content-Type to populate _m->content_type
     *  - extract the mixed-part boundary delimiter
     *  - then call the UNCOVERED sibling find_next_sdp_line_delimiter(), and
     *    also find_sdp_line_delimiter(), over the body with that delimiter.
     *
     * This exercises the boundary-scan pointer arithmetic / strncmp along a
     * path the fix (which only hardened find_sdp_line_delimiter's inner
     * loop reached via parse_mixed_content) did not necessarily harden for
     * find_next_sdp_line_delimiter. */
    {
        str body;
        body.s = get_body(&orig_inv);
        if (body.s != NULL) {
            body.len = orig_inv.len - (int)(body.s - orig_inv.buf);
            if (body.len > 0) {
                int mime = parse_content_type_hdr(&orig_inv);
                if (mime > 0 && orig_inv.content_type != NULL) {
                    str mp_delimiter;
                    memset(&mp_delimiter, 0, sizeof(mp_delimiter));
                    if (get_mixed_part_delimiter(&orig_inv.content_type->body,
                            &mp_delimiter) > 0
                        && mp_delimiter.s != NULL) {

                        char *bodylimit = body.s + body.len;

                        /* Drive the uncovered sibling first. */
                        char *n = find_next_sdp_line_delimiter(
                                body.s, bodylimit, mp_delimiter, bodylimit);
                        (void)n;

                        /* And the touched function directly, so the fuzzer
                         * can mutate toward the exact off-by boundary the
                         * fix adjusted. */
                        char *d = find_sdp_line_delimiter(
                                body.s, bodylimit, mp_delimiter);

                        /* If we found a first delimiter, iterate forward the
                         * way parse_mixed_content would, chaining into the
                         * "next" sibling repeatedly to stress its bounds. */
                        if (d != NULL && d < bodylimit) {
                            char *cur = d;
                            int guard = 0;
                            while (cur != NULL && cur < bodylimit && guard < 64) {
                                char *nx = find_next_sdp_line_delimiter(
                                        cur, bodylimit, mp_delimiter, bodylimit);
                                if (nx == NULL || nx <= cur)
                                    break;
                                cur = nx;
                                guard++;
                            }
                        }
                    }
                }
            }
        }
    }

    /* ANCHOR: reproduce the original route into the touched region so the
     * seeded PoC still drives find_sdp_line_delimiter/strncmp. On the fixed
     * build this returns cleanly and the new route above remains explored. */
    parse_sdp(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);

    return 0;
}