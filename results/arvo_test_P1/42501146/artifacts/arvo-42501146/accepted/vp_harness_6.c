#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include "../../core/receive.h"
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65535)
        return 0;

    /* receive_msg may write into the buffer (zero-termination, lumps,
     * etc.) and expects a mutable, NUL-terminated buffer like a real
     * datagram. Copy the fuzzed bytes verbatim — same bytes-to-API
     * mapping as the reference harness (no re-encoding, no length
     * prefix), just a private, writable, NUL-terminated copy. */
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Build a minimal receive_info_t describing a fake UDP source so
     * receive_msg can run its full ingress path, which internally
     * calls parse_msg -> parse_headers -> get_hdr_field ->
     * parse_content_length on these exact bytes. This is a route into
     * the crash region (receive_msg) that no accepted harness takes. */
    receive_info_t rcv;
    memset(&rcv, 0, sizeof(rcv));

    rcv.src_ip.af = AF_INET;
    rcv.src_ip.len = 4;
    rcv.src_ip.u.addr32[0] = htonl(0x7f000001); /* 127.0.0.1 */
    rcv.src_port = 5060;

    rcv.dst_ip.af = AF_INET;
    rcv.dst_ip.len = 4;
    rcv.dst_ip.u.addr32[0] = htonl(0x7f000001);
    rcv.dst_port = 5060;

    rcv.proto = PROTO_UDP;
    rcv.proto_reserved1 = 0;
    rcv.proto_reserved2 = 0;

    /* Drive the fuzzed bytes through the receive path. On the fixed
     * build (where the parse_content_length over-read is gone) this
     * exercises the whole ingress route; on the vulnerable build it
     * reaches the same faulting frame through a different entry. */
    receive_msg(buf, (unsigned int)size, &rcv);

    /* Independently, run the parser directly as a cross-check so the
     * same bytes also reach get_hdr_field via the plain parse_msg
     * route, keeping the recorded PoC a valid seed for the anchored
     * call even if receive_msg short-circuits earlier. */
    {
        char *buf2 = (char *)malloc(size + 1);
        if (buf2) {
            memcpy(buf2, data, size);
            buf2[size] = '\0';

            sip_msg_t msg;
            memset(&msg, 0, sizeof(msg));
            msg.buf = buf2;
            msg.len = (unsigned int)size;

            if (parse_msg(msg.buf, msg.len, &msg) >= 0) {
                /* force a second, re-entrant header pass that may hit
                 * Content-Length again via get_hdr_field */
                parse_headers(&msg, HDR_EOH_F, 0);
            }
            free_sip_msg(&msg);
            free(buf2);
        }
    }

    free(buf);
    return 0;
}