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

/* Declarations for the SDP helper routines we want to drive directly.
 * These are public (non-static) in sdp_helpr_funcs.c but not all are in the
 * included headers, so declare the ones we call. */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);
int get_mixed_part_delimiter(str* body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ---- Route A: direct drive of the SDP delimiter helpers ----
     * This reaches find_sdp_line_delimiter / find_next_sdp_line_delimiter and
     * get_mixed_part_delimiter WITHOUT going through parse_sdp, i.e. a path the
     * reference harness and prior harnesses never take.
     *
     * We split the carved input into:
     *   - a Content-Type-style header value (for get_mixed_part_delimiter), and
     *   - a multipart body (for find_sdp_line_delimiter).
     * The split length comes from the first byte, so the fuzzer can explore
     * boundary placements of the "--" delimiter relative to the body tail —
     * exactly the condition that makes strncmp(cp1+2, ...) read past plimit.
     */
    if (size >= 2) {
        size_t hdr_len = (size_t)data[0];
        if (hdr_len > size - 1) hdr_len = size - 1;

        const uint8_t *hdr_src = data + 1;
        const uint8_t *body_src = data + 1 + hdr_len;
        size_t body_len = size - 1 - hdr_len;

        /* Build a Content-Type header value buffer for get_mixed_part_delimiter.
         * get_mixed_part_delimiter scans this str for boundary=... */
        char *ct = (char*)malloc(hdr_len + 1);
        if (ct) {
            memcpy(ct, hdr_src, hdr_len);
            ct[hdr_len] = '\0';

            str ct_body;
            ct_body.s = ct;
            ct_body.len = (int)hdr_len;

            str mp_delimiter;
            mp_delimiter.s = NULL;
            mp_delimiter.len = 0;

            int gd = get_mixed_part_delimiter(&ct_body, &mp_delimiter);

            if (gd > 0 && mp_delimiter.s != NULL && mp_delimiter.len >= 0) {
                /* Allocate the body with a tight tail: no trailing padding,
                 * so any read past plimit is a genuine overflow that ASan sees
                 * and that our oracle can reason about. */
                char *body = (char*)malloc(body_len ? body_len : 1);
                if (body) {
                    if (body_len) memcpy(body, body_src, body_len);

                    char *plimit = body + body_len;

                    /* Drive the exact crash-frame function directly. */
                    char *d1 = find_sdp_line_delimiter(body, plimit, mp_delimiter);

                    /* Oracle: any returned delimiter pointer must lie strictly
                     * inside the body buffer [body, plimit).  A pointer at or
                     * past plimit means the scan walked out of bounds. */
                    if (d1 != NULL) {
                        if (d1 < body || d1 >= plimit) {
                            fprintf(stderr,
                                "[oracle:sdp-delim-oob] find_sdp_line_delimiter "
                                "returned %p outside body [%p,%p)\n",
                                (void*)d1, (void*)body, (void*)plimit);
                            abort();
                        }

                        /* Walk the per-part iteration the way parse_mixed_content
                         * does, exercising find_next_sdp_line_delimiter on the
                         * same bytes. */
                        char *cur = d1;
                        int guard = 0;
                        while (cur != NULL && cur < plimit && guard++ < 64) {
                            char *nxt = find_next_sdp_line_delimiter(
                                cur, plimit, mp_delimiter, plimit);
                            if (nxt == NULL) break;
                            if (nxt < body || nxt > plimit) {
                                fprintf(stderr,
                                    "[oracle:sdp-next-oob] "
                                    "find_next_sdp_line_delimiter returned %p "
                                    "outside body [%p,%p)\n",
                                    (void*)nxt, (void*)body, (void*)plimit);
                                abort();
                            }
                            if (nxt <= cur) break; /* no progress */
                            /* advance past this part's delimiter line */
                            cur = nxt + mp_delimiter.len + 2;
                        }
                    }

                    free(body);
                }
            }

            free(ct);
        }
    }

    /* ---- Route B (anchor): full-message path, same bytes-to-API mapping as
     * the reference harness, so the recorded PoC still drives parse_sdp ->
     * parse_mixed_content -> find_sdp_line_delimiter as its seed intends. */
    sip_msg_t orig_inv = { };
    orig_inv.buf = (char*)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    parse_sdp(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}