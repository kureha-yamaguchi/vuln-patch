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
    /* Keep the reference harness byte-to-API mapping EXACTLY so the
     * recorded PoC remains a valid seed: pass (data,size) straight to
     * parse_msg via a buf/len pair, no copy, no NUL padding. */
    sip_msg_t orig_inv = { };
    orig_inv.buf = (char*)data;
    orig_inv.len = size;

    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    /* ---- NEW ROUTE 1: explicitly request Content-Length during the
     * first-pass style walk, driving get_hdr_field->parse_content_length
     * on the same unterminated buffer with the CONTENTLENGTH flag set. */
    parse_headers(&orig_inv, HDR_CONTENTLENGTH_F, 0);

    /* Capture the Content-Length parsed value (if any) from pass 1. */
    long cl_first = -1;
    if (orig_inv.content_length && orig_inv.content_length->parsed) {
        cl_first = (long)(orig_inv.content_length->parsed);
    }

    /* ---- NEW ROUTE 2: re-entrant parse pass (next=1).  This re-walks the
     * header list from msg->unparsed, re-entering the same scanning
     * helpers (H6) over the final, possibly unterminated header.  A fix
     * that only hardens the first pass or relies on previously applied
     * NUL padding can still under-read here. */
    parse_headers(&orig_inv, HDR_EOH_F, 1);

    /* Drive additional whole-message parsing so later headers (which may
     * now be the last, unterminated field) also reach parse_content_length
     * and the other numeric scan helpers via a different flag mix. */
    parse_headers(&orig_inv, HDR_CSEQ_F | HDR_CONTENTLENGTH_F | HDR_VIA_F, 0);

    /* ---- METAMORPHIC ORACLE (oracle:clen-stable) ----
     * If a Content-Length header was parsed, its stored value must be
     * stable across an additional request for the same flag; parse_headers
     * must not silently change an already-parsed header's value.  Any
     * correct implementation keeps the first-parsed hdr->parsed intact. */
    parse_headers(&orig_inv, HDR_CONTENTLENGTH_F, 0);
    if (orig_inv.content_length && orig_inv.content_length->parsed) {
        long cl_second = (long)(orig_inv.content_length->parsed);
        if (cl_first != -1 && cl_second != cl_first) {
            fprintf(stderr,
                "[oracle:clen-stable] Content-Length value changed across "
                "repeated parse_headers: %ld -> %ld\n", cl_first, cl_second);
            abort();
        }
    }

    /* Also exercise the generic deeper parsers the reference harness uses,
     * now against the re-entrantly-parsed message state. */
    parse_sdp(&orig_inv);
    parse_headers(&orig_inv, HDR_TO_F, 0);
    parse_contact_header(&orig_inv);
    parse_refer_to_header(&orig_inv);
    parse_to_header(&orig_inv);
    parse_pai_header(&orig_inv);
    parse_diversion_header(&orig_inv);
    parse_privacy(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}