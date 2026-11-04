#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include "../../core/globals.h"
#include "../../core/msg_translator.h"
#include "../../core/ip_addr.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Feed the raw fuzz bytes to build_sip_msg_from_buf, the public
     * translator entry point that is NOT exercised by prior harnesses.
     * It parses the message and prepares it for translation. We then
     * force the TCP proto branch so that adjust_clen() actually invokes
     * parse_headers(HDR_CONTENTLENGTH_F,0) -> get_hdr_field ->
     * parse_content_length over the NON-NUL-terminated msg->buf.
     *
     * Keep the PoC's bytes-to-API mapping intact: the fuzz bytes ARE the
     * SIP message, passed with their true length, no padding, no prefix.
     */

    /* build_sip_msg_from_buf takes its own copy of the buffer into a
     * freshly allocated, unpadded region sized exactly to len, so the
     * end-of-buffer under-read assumption is preserved. */
    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));

    /* build_sip_msg_from_buf(msg, buf, len, id):
     *   - sets up msg->buf/len from the copied buffer
     *   - calls parse_msg internally */
    if (build_sip_msg_from_buf(&msg, (char *)data, (int)size, 0) < 0) {
        /* parse failed; nothing further to drive. */
        free_sip_msg(&msg);
        return 0;
    }

    /* Force the TCP branch of adjust_clen. The receive-info proto and the
     * send-destination proto both influence which branch the translator
     * walks; set them to PROTO_TCP so adjust_clen parses Content-Length. */
    msg.rcv.proto = PROTO_TCP;
    msg.rcv.src_ip.af = AF_INET;
    msg.rcv.dst_ip.af = AF_INET;

    /* Drive the translator, which internally calls adjust_clen(msg, 0,
     * proto). sip_msg_update_buffer rebuilds the on-wire buffer; its
     * build path walks the Content-Length lump preparation and thus the
     * parse_headers(HDR_CONTENTLENGTH_F) scan over the unpadded buffer. */
    {
        str obuf;
        memset(&obuf, 0, sizeof(obuf));
        /* Primary route: translator rebuild (reaches adjust_clen). */
        sip_msg_update_buffer(&msg, &obuf);
        if (obuf.s)
            pkg_free(obuf.s);
    }

    /* Secondary, direct confirmation of the same scan on the same buffer:
     * explicitly request Content-Length parsing (this is the exact header
     * flag adjust_clen requests). On a fixed build this runs to completion;
     * on the vulnerable build the under-read fires here if not already. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

    free_sip_msg(&msg);
    return 0;
}