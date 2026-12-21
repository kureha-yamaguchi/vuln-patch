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
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "INVITE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP a;branch=z9hG4bK-fuzz\r\n";
    const uint8_t *header = data;
    size_t header_size = size;
    size_t prefix_size = sizeof(prefix) - 1;
    char *buf;
    sip_msg_t msg = {0};
    sip_msg_t original = {0};
    struct dest_info dst = {0};
    unsigned int wire_len = 0;
    char *wire;
    size_t i;

    if (size == 0 || size > 4096)
        return 0;

    /*
     * The recorded input has a first line followed by "L:3 ". Replace
     * only that first line: the remaining bytes, including the compact
     * header name and unterminated value, remain entirely fuzz-controlled.
     */
    for (i = 0; i < size; ++i) {
        if (data[i] == '\n') {
            header = data + i + 1;
            header_size = size - i - 1;
            break;
        }
    }

    if (header_size != 0) {
        buf = malloc(prefix_size + header_size);
        if (buf != NULL) {
            memcpy(buf, prefix, prefix_size);
            memcpy(buf + prefix_size, header, header_size);

            /* Parse through the earlier Via, leaving the header for the
             * TCP translation path's Content-Length lookup. */
            if (build_sip_msg_from_buf(&msg, buf,
                                      (int)(prefix_size + header_size), 0) == 0) {
                dst.proto = PROTO_TCP;
                wire = build_req_buf_from_sip_req(&msg, &wire_len, &dst, 0);
                if (wire != NULL)
                    pkg_free(wire);
            }

            free_sip_msg(&msg);
            free(buf);
        }
    }

    /* Preserve the reference target's unmodified bytes-to-parser mapping. */
    original.buf = (char *)data;
    original.len = size;
    parse_msg(original.buf, original.len, &original);
    free_sip_msg(&original);
    return 0;
}