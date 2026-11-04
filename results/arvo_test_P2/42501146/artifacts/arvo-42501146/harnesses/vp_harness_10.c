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
#include "../../core/parser/parse_content.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/* Minimal receive_info_t so receive_msg has a valid rcv context. */
static void init_rcv(receive_info_t *ri)
{
    memset(ri, 0, sizeof(*ri));
    ri->proto = PROTO_UDP;

    ri->src_ip.af = AF_INET;
    ri->src_ip.len = 4;
    ri->src_ip.u.addr32[0] = 0x0100007f; /* 127.0.0.1 */
    ri->src_port = 5060;

    ri->dst_ip.af = AF_INET;
    ri->dst_ip.len = 4;
    ri->dst_ip.u.addr32[0] = 0x0100007f;
    ri->dst_port = 5060;

    ri->bind_address = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Metamorphic / oracle probe of parse_content_length directly ----
     * Build a writable copy of the raw bytes and run parse_content_length
     * over it twice with slightly different end markers; the parsed length
     * value must be identical whenever both succeed on the same prefix.
     * This exercises the touched region before (and independently of) the
     * receive_msg route below, catching a fix that only suppressed the OOB
     * read symptom while still mis-parsing the number.
     */
    {
        char *buf = (char *)malloc(size);
        if (buf) {
            memcpy(buf, data, size);
            char *end = buf + size;

            int len1 = -111;
            char *r1 = parse_content_length(buf, end, &len1);

            if (r1 != 0 && r1 > buf && r1 <= end) {
                /* Re-parse the exact consumed span: must agree on number. */
                int len2 = -222;
                char *r2 = parse_content_length(buf, r1, &len2);
                if (r2 != 0) {
                    if (len1 != len2) {
                        fprintf(stderr,
                            "[oracle:clen-reparse] parse_content_length "
                            "disagreed on length: %d vs %d\n", len1, len2);
                        abort();
                    }
                    if (r2 > r1) {
                        fprintf(stderr,
                            "[oracle:clen-overrun] re-parse consumed past "
                            "first result end: %p > %p\n",
                            (void *)r2, (void *)r1);
                        abort();
                    }
                }
            }
            free(buf);
        }
    }

    /* ---- New route into the region: receive_msg -> parse_msg -> ...
     * parse_content_length. receive_msg wants a writable, NUL-terminated
     * buffer; preserve the raw bytes-to-buffer mapping so the recorded PoC
     * remains a valid seed.
     */
    {
        char *rbuf = (char *)malloc(size + 1);
        if (!rbuf)
            return 0;
        memcpy(rbuf, data, size);
        rbuf[size] = '\0';

        receive_info_t ri;
        init_rcv(&ri);

        receive_msg(rbuf, (unsigned int)size, &ri);

        free(rbuf);
    }

    return 0;
}