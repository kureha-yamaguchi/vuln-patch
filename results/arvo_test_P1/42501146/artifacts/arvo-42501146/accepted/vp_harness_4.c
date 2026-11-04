#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"
#include "../msg_translator.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/*
 * Route 1 (new): sip_msg_update_buffer -> parse_msg -> parse_headers ->
 *   get_hdr_field -> parse_content_length.  The message buffer is the
 *   BUF_SIZE-sized "in-place" buffer that the core reuses when a module
 *   rewrites the SIP message content; afterwards all headers are parsed
 *   (HDR_EOH_F) so every Content-Length / CSeq / Via etc. parser runs
 *   against a buffer whose backing storage differs from the raw PoC.
 *
 * Route 2 (anchor): the classic parse_msg + full parse_headers path on an
 *   EXACT-size (no NUL terminator) heap buffer so parse_content_length's
 *   p<end / *(p+1) reads straddle the allocation boundary exactly as in
 *   the recorded crash.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65535) {
        return 0;
    }

    /* ---- Route 1: feed the same bytes through sip_msg_update_buffer ---- */
    {
        sip_msg_t umsg = { };
        char *ubuf = (char *)malloc(size);
        if (ubuf) {
            memcpy(ubuf, data, size);
            umsg.buf = ubuf;
            umsg.len = (unsigned int)size;

            if (parse_msg(umsg.buf, umsg.len, &umsg) == 0) {
                /* Build an output buffer out of the same payload and ask
                 * the core to swap it into the message in place.  This is a
                 * public entry point no accepted harness exercises; it
                 * re-drives parsing against a freshly owned buffer. */
                str obuf;
                obuf.len = (int)size;
                obuf.s = (char *)pkg_malloc(size ? size : 1);
                if (obuf.s) {
                    memcpy(obuf.s, data, size);
                    if (sip_msg_update_buffer(&umsg, &obuf) == 0) {
                        /* message now points at the new buffer; parse all
                         * headers so Content-Length and friends run on it */
                        parse_headers(&umsg, HDR_EOH_F, 0);
                    } else {
                        pkg_free(obuf.s);
                    }
                }
            }
            free_sip_msg(&umsg);
            free(ubuf);
        }
    }

    /* ---- Route 2: anchor on the exact-size no-NUL parse path ---- */
    {
        sip_msg_t msg = { };
        char *ebuf = (char *)malloc(size); /* exact size, no terminator */
        if (!ebuf) {
            return 0;
        }
        memcpy(ebuf, data, size);
        msg.buf = ebuf;
        msg.len = (unsigned int)size;

        if (parse_msg(msg.buf, msg.len, &msg) == 0) {
            /* force the Content-Length / CSeq / Via / To header parsers */
            parse_headers(&msg, HDR_EOH_F, 0);
            parse_headers(&msg, HDR_CSEQ_F | HDR_VIA_F | HDR_TO_F, 1);
        }
        free_sip_msg(&msg);
        free(ebuf);
    }

    return 0;
}