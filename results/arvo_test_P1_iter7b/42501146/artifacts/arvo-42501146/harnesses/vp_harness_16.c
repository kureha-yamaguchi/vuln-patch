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

#include "../../core/id.h"
#include "../../core/str.h"

/* mangler utils: patch_content_length is a public (non-static) helper */
int patch_content_length(struct sip_msg *msg, unsigned int newValue);

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!inited) {
        ksr_hname_init_index();
        inited = 1;
    }
    if (size < 1)
        return 0;

    /*
     * Build a container IN the harness so the fuzzer starts inside the
     * right dialect: a minimal but valid SIP request start-line plus a
     * mandatory Via (so parse_msg's first pass walks past it), then the
     * attacker-controlled bytes spliced in as the TRAILING header(s).
     *
     * The crucial property for H2's root cause: the message buffer is NOT
     * NUL-padded and ends INSIDE the final (Content-Length) header body,
     * so parse_content_length reads one byte past the allocation.
     *
     * We do not append any terminating CRLF after the fuzz bytes, letting
     * the fuzzer end the buffer anywhere inside the final header.
     */
    static const char prefix[] =
        "MESSAGE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP h\r\n";
    const size_t plen = sizeof(prefix) - 1;

    /* Exact-size allocation so ASan can see an under-read past the end. */
    size_t total = plen + size;
    char *buf = (char *)malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, prefix, plen);
    memcpy(buf + plen, data, size);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)total;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /*
     * NEW ROUTE (not in the already-called set): get_to_uid() ->
     * parse_headers(HDR_TO_F|HDR_FROM_F...) walks the live msg buffer
     * through a different public entry point than the reference harness.
     * It drives the same unterminated buffer through the header loop.
     */
    {
        str uid;
        memset(&uid, 0, sizeof(uid));
        /* drives parse_headers on the raw msg buffer via a distinct caller */
        (void)get_to_uid(&uid, &msg);
    }

    /*
     * ANCHOR (H2): patch_content_length -> parse_headers(HDR_CONTENTLENGTH_F)
     * -> get_hdr_field -> parse_content_length over the same non-padded
     * buffer. newValue carved from the fuzz bytes so it is not clamped.
     */
    {
        unsigned int newValue =
            (unsigned int)data[0] |
            ((size > 1 ? (unsigned int)data[1] : 0u) << 8) |
            ((size > 2 ? (unsigned int)data[2] : 0u) << 16) |
            ((size > 3 ? (unsigned int)data[3] : 0u) << 24);
        (void)patch_content_length(&msg, newValue);
    }

    /*
     * Re-entrant second pass: force a fresh walk of the final, unterminated
     * Content-Length header (sibling hypothesis exercised on this route).
     */
    (void)parse_headers(&msg, HDR_EOH_F, 0);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}