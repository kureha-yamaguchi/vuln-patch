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

/* Declarations for the region functions we reach directly (public in sdp.h /
 * sdp_helpr_funcs.h which sdp.h pulls in). We call them on a body we carve
 * ourselves, bypassing parse_sdp()'s content-type gating so we drive the
 * boundary-delimiter machinery through a different entry path:
 *   get_mixed_part_delimiter() on the raw Content-Type body, then
 *   find_sdp_line_delimiter() / find_next_sdp_line_delimiter() iterated
 *   like parse_mixed_content does, PLUS an oracle that checks the delimiter
 *   scanner never returns a pointer outside [body, body+len].
 */

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Carve: first byte selects how many leading bytes become the "delimiter
     * token" portion, the rest is the multipart body. This lets the fuzzer
     * vary delimiter length vs body length independently - the exact relation
     * the patch guards (cp1+2+delimiter.len vs plimit). */
    size_t dlen = (size_t)data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;
    if (dlen > plen)
        dlen = plen;

    /* Build a Content-Type-like body holding "...boundary=<token>" so that
     * get_mixed_part_delimiter() extracts a real delimiter str that points
     * INTO our heap buffer, exercising the depth-1 route-in on its own. */
    /* ct buffer: "multipart/mixed;boundary=" + token */
    static const char pfx[] = "multipart/mixed;boundary=";
    size_t pfxlen = sizeof(pfx) - 1;
    char *ct = (char*)malloc(pfxlen + dlen + 1);
    if (!ct)
        return 0;
    memcpy(ct, pfx, pfxlen);
    memcpy(ct + pfxlen, payload, dlen);
    ct[pfxlen + dlen] = '\0';

    str ct_body;
    ct_body.s = ct;
    ct_body.len = (int)(pfxlen + dlen);

    str delimiter;
    delimiter.s = NULL;
    delimiter.len = 0;

    int have_delim = get_mixed_part_delimiter(&ct_body, &delimiter);

    if (have_delim > 0 && delimiter.s != NULL && delimiter.len >= 0) {
        /* Copy the remaining payload into its own heap buffer (no NUL
         * padding) so ASan has a tight redzone right after plimit - this is
         * what makes the sibling out-of-bounds read observable. */
        char *body = NULL;
        if (plen > 0) {
            body = (char*)malloc(plen);
            if (body) {
                memcpy(body, payload, plen);

                char *bodylimit = body + plen;

                /* Oracle guard: find_sdp_line_delimiter must only ever return
                 * NULL or a pointer inside [body, bodylimit). A fix that
                 * merely suppresses the original crash but still returns an
                 * out-of-range pointer is caught here. */
                char *d1 = find_sdp_line_delimiter(body, bodylimit, delimiter);
                if (d1 != NULL) {
                    if (d1 < body || d1 >= bodylimit) {
                        fprintf(stderr,
                            "[oracle:delim-range] find_sdp_line_delimiter "
                            "returned out-of-range pointer\n");
                        abort();
                    }

                    /* Walk the applications the way parse_mixed_content does,
                     * but driving find_next_sdp_line_delimiter directly - a
                     * call order no accepted harness uses. */
                    char *d2 = d1;
                    int guard = 0;
                    for (;;) {
                        char *cur = d2;
                        if (cur == NULL || cur >= bodylimit)
                            break;
                        d2 = find_next_sdp_line_delimiter(cur, bodylimit,
                                delimiter, bodylimit);
                        if (d2 == NULL)
                            break;
                        if (d2 < body || d2 > bodylimit) {
                            fprintf(stderr,
                                "[oracle:next-delim-range] "
                                "find_next_sdp_line_delimiter out of range\n");
                            abort();
                        }
                        if (d2 <= cur)  /* no forward progress */
                            break;
                        if (++guard > 4096)
                            break;
                    }
                }
                free(body);
            }
        }
    }

    free(ct);
    return 0;
}