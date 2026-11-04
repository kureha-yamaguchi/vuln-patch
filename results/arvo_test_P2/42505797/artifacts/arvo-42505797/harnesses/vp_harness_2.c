#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Prototypes of public project functions (declared in the project's own
 * headers sdp_helpr_funcs.h / parse_content.h / parser_f.h / msg_parser.h). */
char *find_next_sdp_line_delimiter(char *p, char *plimit, str delimiter, char *defptr);
int get_mixed_part_delimiter(str *body, str *mp_delimiter);
int parse_content_type_hdr(struct sip_msg *const msg);
char *get_body(sip_msg_t *const msg);
char *eat_line(char *buffer, unsigned int len);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/* Walk the multipart body boundary-by-boundary through the sibling entry
 * point find_next_sdp_line_delimiter(), the same way parse_mixed_content()
 * iterates parts, but driven directly from the harness. */
static void walk_mixed_parts(sip_msg_t *msg)
{
    str body, delim;
    char *bodylimit, *p, *n, *rest;
    int iter;

    body.s = get_body(msg);
    if (body.s == NULL)
        return;
    body.len = msg->len - (int)(body.s - msg->buf);
    if (body.len <= 0)
        return;

    if (parse_content_type_hdr(msg) <= 0)
        return;
    if (msg->content_type == NULL)
        return;
    if (get_mixed_part_delimiter(&msg->content_type->body, &delim) <= 0)
        return;
    if (delim.s == NULL || delim.len <= 0)
        return;

    bodylimit = body.s + body.len;
    p = body.s;
    for (iter = 0; iter < 4096; iter++) {
        n = find_next_sdp_line_delimiter(p, bodylimit, delim, bodylimit);
        if (n == NULL) {
            fprintf(stderr, "[oracle:next_delim_null] defptr not honoured\n");
            abort();
        }
        if (n < p || n > bodylimit) {
            fprintf(stderr, "[oracle:next_delim_range] result %p outside [%p,%p]\n",
                    (void *)n, (void *)p, (void *)bodylimit);
            abort();
        }
        if (n != bodylimit) {
            /* A returned boundary must actually start with "--" + delimiter
             * and lie fully inside the body. */
            if (n + 2 + delim.len > bodylimit) {
                fprintf(stderr, "[oracle:next_delim_overrun] boundary runs past body end\n");
                abort();
            }
            if (n[0] != '-' || n[1] != '-' ||
                memcmp(n + 2, delim.s, delim.len) != 0) {
                fprintf(stderr, "[oracle:next_delim_mismatch] returned position is not a boundary\n");
                abort();
            }
            /* exercise the per-part header line skip like parse_mixed_content */
            if (bodylimit - (n + 2 + delim.len) > 0) {
                rest = eat_line(n + 2 + delim.len,
                                (unsigned int)(bodylimit - (n + 2 + delim.len)));
                (void)rest;
            }
        }
        if (n <= p || n >= bodylimit)
            break;
        p = n;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t orig_inv = { };
    orig_inv.buf = (char *)data;
    orig_inv.len = size;

    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    /* New route into the touched region first. */
    walk_mixed_parts(&orig_inv);

    /* Then the anchored full SDP parse. */
    parse_sdp(&orig_inv);

    parse_headers(&orig_inv, HDR_TO_F, 0);
    parse_contact_header(&orig_inv);
    parse_to_header(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}