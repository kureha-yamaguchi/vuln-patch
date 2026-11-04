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

/* These sibling helpers live in sdp_helpr_funcs.c and are declared in sdp.h's
 * helper set; prototype them here in case the included header does not expose
 * them directly. They have external linkage in the vulnerable checkout. */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- NEW ROUTE: drive the line-delimiter finders directly ----
     * Instead of only reaching find_sdp_line_delimiter through
     * parse_sdp -> parse_mixed_content, we construct a body + delimiter
     * straight from the fuzzed bytes and call both sibling finders.
     * This exercises the touched region along a path parse_sdp never
     * constrains (arbitrary delimiter length vs. body length), which is
     * exactly where the off-by-one on plimit lives.
     */
    if (size >= 2) {
        /* First byte selects a small delimiter length (1..8). */
        size_t dlen = (data[0] & 0x07) + 1;
        if (dlen + 1 < size) {
            /* delimiter taken from the bytes right after the length byte */
            str delim;
            delim.s = (char*)(data + 1);
            delim.len = (int)dlen;

            /* remaining bytes form the "body" we scan for "--<delim>" */
            char *body = (char*)(data + 1 + dlen);
            size_t body_len = size - 1 - dlen;
            char *plimit = body + body_len;

            /* Direct call into the touched function. On the vulnerable
             * build, a short tail after a "--" can walk strncmp past plimit. */
            char *r1 = find_sdp_line_delimiter(body, plimit, delim);

            /* Sibling entry point that also calls into the delimiter scan. */
            char *r2 = find_next_sdp_line_delimiter(body, plimit, delim, plimit);

            /* ---- ORACLE: any value returned by these scanners must point
             * strictly inside the [body, plimit) range (or be NULL/defptr).
             * No sanitizer checks this relation; a fix that merely stops the
             * OOB read but still returns an out-of-range pointer would be
             * caught here. */
            if (r1 != NULL && (r1 < body || r1 > plimit)) {
                fprintf(stderr,
                    "[oracle:delim-range] find_sdp_line_delimiter returned "
                    "pointer outside body range\n");
                abort();
            }
            if (r2 != NULL && r2 != plimit && (r2 < body || r2 > plimit)) {
                fprintf(stderr,
                    "[oracle:next-delim-range] find_next_sdp_line_delimiter "
                    "returned pointer outside body range\n");
                abort();
            }
        }
    }

    /* ---- ANCHOR: keep the reference harness's bytes-to-API mapping so the
     * recorded PoC remains a valid seed and reaches parse_sdp as before. */
    sip_msg_t orig_inv = { };
    orig_inv.buf = (char*)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    parse_sdp(&orig_inv);

    parse_headers(&orig_inv, HDR_TO_F, 0);

cleanup:
    free_sip_msg(&orig_inv);

    return 0;
}