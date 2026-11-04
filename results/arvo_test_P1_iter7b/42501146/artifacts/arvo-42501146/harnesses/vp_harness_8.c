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

#include "../../core/receive.h"
#include "../../core/ip_addr.h"
#include "../../core/globals.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65535)
        return 0;

    /* receive_msg() may modify the buffer in place (it treats buf as a
     * working area). It expects the caller-owned buffer, so hand it a
     * fresh copy sized exactly to `size` — NOT NUL padded — so that a
     * message ending inside a Content-Length body still reads past the
     * end exactly as parse_msg does on an untrusted network buffer.
     * This is the whole point: the same under-read assumption via a
     * different, not-yet-exercised public entry point (receive_msg). */
    char *buf = (char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Build a minimal but valid receive_info_t so receive_msg() doesn't
     * crash before reaching the parser. Keep it on the stack, zeroed. */
    receive_info_t rcv;
    memset(&rcv, 0, sizeof(rcv));

    rcv.proto = PROTO_UDP;

    /* source address: loopback IPv4 */
    rcv.src_ip.af = AF_INET;
    rcv.src_ip.len = 4;
    rcv.src_ip.u.addr32[0] = htonl(0x7f000001);
    rcv.src_port = 5060;

    /* destination address: loopback IPv4 */
    rcv.dst_ip.af = AF_INET;
    rcv.dst_ip.len = 4;
    rcv.dst_ip.u.addr32[0] = htonl(0x7f000001);
    rcv.dst_port = 5060;

    rcv.bind_address = NULL;

    /* Drive the untrusted buffer through the receive path. This reaches
     * parse_msg -> parse_headers -> get_hdr_field -> parse_content_length
     * over the exact `size`-byte unpadded buffer, i.e. the same root-cause
     * under-read, but through receive_msg() rather than a direct parse_msg
     * call that the existing harnesses make. */
    receive_msg(buf, (unsigned int)size, &rcv);

    free(buf);
    return 0;
}