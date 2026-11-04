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

#include "../../core/ip_addr.h"
#include "../../core/receive.h"

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        ksr_hname_init_index();
        g_init = 1;
    }

    if (size < 2)
        return 0;

    /* Carve a proto selector from the first byte so the fuzzer can steer the
     * USE_TCP / adjust_clen-style branch inside the receive/forward path.
     * Leave the whole range open (do not clamp to a "safe" value). */
    unsigned char proto_sel = data[0];
    int proto;
    switch (proto_sel & 0x03) {
        case 0: proto = PROTO_UDP; break;
        case 1: proto = PROTO_TCP; break;
        case 2: proto = PROTO_TLS; break;
        default: proto = PROTO_SCTP; break;
    }

    /* The remaining bytes are the raw SIP message, passed to receive_msg
     * exactly as-is (no length prefix, no re-encoding) — the same bytes-to-API
     * mapping the reference harness uses for parse_msg, so the recorded PoC
     * (shifted by one carve byte) remains a valid seed. receive_msg owns a
     * writable buffer, so copy into a fresh malloc'd buffer that is NOT
     * NUL-padded beyond its own length, preserving the under-read condition. */
    size_t msg_len = size - 1;
    char *buf = (char *)malloc(msg_len);
    if (!buf)
        return 0;
    memcpy(buf, data + 1, msg_len);

    /* Build the receive_info_t container the public entry point requires:
     * source/destination addresses and the fuzzer-selected proto, so execution
     * enters the parser region through receive_msg -> parse_msg / parse_headers
     * (and log_callid_set, do_forward_reply-style paths) rather than through the
     * generic fuzz target's direct parse_msg call. */
    receive_info_t ri;
    memset(&ri, 0, sizeof(ri));

    ri.src_ip.af = AF_INET;
    ri.src_ip.len = 4;
    ri.src_ip.u.addr[0] = 127;
    ri.src_ip.u.addr[1] = 0;
    ri.src_ip.u.addr[2] = 0;
    ri.src_ip.u.addr[3] = 1;
    ri.src_port = 5060;

    ri.dst_ip.af = AF_INET;
    ri.dst_ip.len = 4;
    ri.dst_ip.u.addr[0] = 127;
    ri.dst_ip.u.addr[1] = 0;
    ri.dst_ip.u.addr[2] = 0;
    ri.dst_ip.u.addr[3] = 1;
    ri.dst_port = 5060;

    ri.proto = proto;
    ri.proto_reserved1 = 0;
    ri.proto_reserved2 = 0;
    ri.bind_address = NULL;

    su_init_sockaddr(&ri.src_su, &ri.src_ip, ri.src_port);

    /* Drive the raw, non-NUL-padded buffer through the receive path. This
     * reaches parse_msg/parse_headers -> get_hdr_field -> parse_content_length
     * over an untrusted buffer along a route no accepted harness walks
     * (receive_msg is in the 'not yet exercised' list). */
    (void)receive_msg(buf, (unsigned int)msg_len, &ri);

    free(buf);
    return 0;
}