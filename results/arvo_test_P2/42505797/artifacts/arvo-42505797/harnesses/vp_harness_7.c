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

/*
 * New route into find_sdp_line_delimiter / find_next_sdp_line_delimiter.
 *
 * Instead of driving bytes through parse_msg -> parse_sdp (the already-walked
 * path), this harness carves a delimiter out of the first bytes of the input
 * and calls the SDP helper entry points directly with an attacker-controlled
 * (body, delimiter) pair:
 *
 *   - get_mixed_part_delimiter()   (sibling helper, delimiter extraction)
 *   - find_sdp_line_delimiter()    (the touched function, called directly)
 *   - find_next_sdp_line_delimiter() (uncovered function to steer toward)
 *
 * This reaches strncmp inside find_sdp_line_delimiter along a path where the
 * delimiter length is chosen independently of the body contents, exercising
 * the boundary check the fix added (cp1+2+delimiter.len >= plimit) and its
 * sibling off-by-one in find_next_sdp_line_delimiter, which the fix did NOT
 * touch.
 *
 * It also runs an oracle: find_next_sdp_line_delimiter must never return a
 * pointer outside the [body.s, body.s+body.len] range.
 */

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* First byte: delimiter length (bounded). Remaining bytes split into the
     * delimiter string and the body payload. */
    size_t dlen = data[0];
    const uint8_t *rest = data + 1;
    size_t rest_len = size - 1;

    if (dlen > rest_len)
        dlen = rest_len;
    /* cap delimiter to something sane */
    if (dlen > 64)
        dlen = 64;

    /* delimiter buffer (own copy, so helpers see exactly our bytes) */
    char *dbuf = (char*)malloc(dlen ? dlen : 1);
    if (!dbuf)
        return 0;
    if (dlen)
        memcpy(dbuf, rest, dlen);

    /* body buffer = remainder after delimiter bytes */
    size_t body_len = rest_len - dlen;
    char *bbuf = (char*)malloc(body_len ? body_len : 1);
    if (!bbuf) {
        free(dbuf);
        return 0;
    }
    if (body_len)
        memcpy(bbuf, rest + dlen, body_len);

    str delimiter;
    delimiter.s = dbuf;
    delimiter.len = (int)dlen;

    str body;
    body.s = bbuf;
    body.len = (int)body_len;

    char *plimit = body.s + body.len;

    /* Route 1: direct call into the touched function with an independently
     * chosen delimiter length -- exercises the boundary math directly. */
    char *d1 = find_sdp_line_delimiter(body.s, plimit, delimiter);

    /* Oracle: any returned pointer must lie within the body buffer. */
    if (d1 != NULL) {
        if (d1 < body.s || d1 >= plimit) {
            fprintf(stderr,
                "[oracle:fsld-range] find_sdp_line_delimiter returned pointer "
                "out of [body, body+len) range\n");
            abort();
        }

        /* Route 2: the sibling uncovered function, walking from the first
         * delimiter found. */
        char *d2 = find_next_sdp_line_delimiter(d1, plimit, delimiter, plimit);
        if (d2 != NULL && (d2 < body.s || d2 > plimit)) {
            fprintf(stderr,
                "[oracle:fnsld-range] find_next_sdp_line_delimiter returned "
                "pointer out of [body, body+len] range\n");
            abort();
        }
    }

    /* Route 3: also run the delimiter-extraction helper on the same bytes
     * (a different entry into the helper file), treating the body as a
     * Content-Type-style value. */
    {
        str ct;
        str mp;
        ct.s = bbuf;
        ct.len = (int)body_len;
        memset(&mp, 0, sizeof(mp));
        if (get_mixed_part_delimiter(&ct, &mp) > 0 && mp.s != NULL && mp.len > 0) {
            /* Drive the extracted delimiter back through the touched function
             * over the same body -- a second, data-derived delimiter path. */
            char *d3 = find_sdp_line_delimiter(body.s, plimit, mp);
            if (d3 != NULL && (d3 < body.s || d3 >= plimit)) {
                fprintf(stderr,
                    "[oracle:fsld-range2] find_sdp_line_delimiter (derived "
                    "delimiter) returned out-of-range pointer\n");
                abort();
            }
        }
    }

    free(bbuf);
    free(dbuf);
    return 0;
}