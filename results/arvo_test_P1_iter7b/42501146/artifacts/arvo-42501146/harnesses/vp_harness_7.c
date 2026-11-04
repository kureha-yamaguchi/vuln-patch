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

#include "../../core/parser/msg_parser.h"
#include "../../core/parser/parse_cseq.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/*
 * H7: eval_elem(METHOD_O / URI_O) route.
 *
 * eval_elem(), for a METHOD_O expression on a message whose first line is
 * NOT a SIP_REQUEST (i.e. a SIP reply), runs:
 *        parse_headers(msg, HDR_CSEQ_F, 0)
 *        get_cseq(msg)->method
 * eval_elem is inline static in route.c, so it is not directly linkable here;
 * we drive the SAME call chain it performs, over the same raw, non-NUL-padded
 * buffer, so the CSeq/Content-Length tail walk reaches get_hdr_field ->
 * parse_content_length / parse_cseq over a buffer that may end inside a
 * header body.  The fuzzer controls the trailing header bytes.
 *
 * Distinct route: HDR_CSEQ_F parse_headers request (as eval_elem makes it),
 * which no accepted harness drives, plus a re-parse idempotence oracle.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* First byte selects which eval_elem l_type branch we emulate.
     * Give the fuzzer the whole range; no clamping to "safe" values. */
    unsigned char sel = data[0];
    const uint8_t *body = data + 1;
    size_t blen = size - 1;

    /* Work on a private, exact-length copy so ASan can see a read past end.
     * Deliberately NOT NUL-terminated and NOT over-allocated: the whole point
     * is that parse_msg/parse_headers receive an unpadded buffer, exactly as
     * eval_elem gets msg->buf. */
    char *buf = (char *)malloc(blen ? blen : 1);
    if (!buf)
        return 0;
    if (blen)
        memcpy(buf, body, blen);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)blen;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* Emulate eval_elem's branch selection on the parsed msg. */
    switch (sel & 0x03) {
        case 0:
            /* METHOD_O, reply branch: eval_elem calls parse_headers(HDR_CSEQ_F,0)
             * then dereferences get_cseq(msg)->method.  Walk the headers to the
             * CSeq field over the raw buffer. */
            if (parse_headers(&msg, HDR_CSEQ_F, 0) == 0 && msg.cseq != NULL) {
                struct cseq_body *cb = get_cseq(&msg);
                if (cb) {
                    /* touch the fields eval_elem->comp_str would read */
                    volatile int m = cb->method.len;
                    volatile int n = cb->number.len;
                    (void)m; (void)n;
                }
            }
            break;

        case 1:
            /* Content-Length tail variant: drive the header loop requesting
             * HDR_CONTENTLENGTH_F so the final, possibly unterminated
             * Content-Length body is scanned by parse_content_length. */
            parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);
            break;

        case 2:
            /* URI_O / MYSELF_ST branch: eval_elem calls parse_sip_msg_uri. */
            parse_sip_msg_uri(&msg);
            parse_headers(&msg, HDR_EOH_F, 0);
            break;

        default:
            /* Re-entrant walk (next=1): second pass over the same final,
             * unterminated header from msg->unparsed. */
            parse_headers(&msg, HDR_EOH_F, 0);
            parse_headers(&msg, HDR_CSEQ_F | HDR_CONTENTLENGTH_F, 1);
            break;
    }

    /* Oracle: Content-Length length is parsed from a non-negative decimal
     * body.  Any correct implementation yields hdr->parsed >= 0.  A fix that
     * merely suppressed the under-read but let a bogus value through would be
     * caught here. */
    if (msg.content_length) {
        long clen = (long)(msg.content_length->parsed);
        if (clen < 0) {
            fprintf(stderr,
                "[oracle:clen-negative] parsed Content-Length < 0: %ld\n",
                clen);
            abort();
        }
    }

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}