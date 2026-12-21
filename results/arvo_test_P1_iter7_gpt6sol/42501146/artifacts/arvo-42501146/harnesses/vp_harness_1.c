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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static const char prefix[] =
        "INVITE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/TCP example.org;branch=z9hG4bK-1\r\n";
    const uint8_t *field = data;
    size_t field_len = size;
    size_t i;

    if (!initialized) {
        ksr_hname_init_index();
        initialized = 1;
    }

    if (size > 8192)
        return 0;

    /*
     * The recorded input has a first line followed by "L:3 ". Use its
     * header bytes unchanged in a request whose Via can be parsed before
     * the TCP translation asks for Content-Length.
     */
    for (i = 0; i < size; ++i) {
        if (data[i] == '\n') {
            field = data + i + 1;
            field_len = size - i - 1;
            break;
        }
    }

    if (field_len != 0) {
        const size_t prefix_len = sizeof(prefix) - 1;
        const size_t wire_len = prefix_len + field_len;
        char *wire = malloc(wire_len);

        if (wire != NULL) {
            sip_msg_t msg = {0};

            memcpy(wire, prefix, prefix_len);
            memcpy(wire + prefix_len, field, field_len);
            msg.buf = wire;
            msg.len = wire_len;

            if (parse_msg(msg.buf, msg.len, &msg) == 0) {
                struct dest_info dst = {0};
                unsigned int translated_len = 0;
                unsigned int mode = 0;
                char *translated;

                dst.proto = PROTO_TCP;
#ifdef BUILD_NO_LOCAL_VIA
                mode |= BUILD_NO_LOCAL_VIA;
#endif
#ifdef BUILD_NO_VIA1_UPDATE
                mode |= BUILD_NO_VIA1_UPDATE;
#endif
                translated = build_req_buf_from_sip_req(
                    &msg, &translated_len, &dst, mode);
                if (translated != NULL)
                    pkg_free(translated);
            }

            free_sip_msg(&msg);
            free(wire);
        }
    }

    /* Preserve the reference target's direct bytes-to-parser mapping. */
    {
        sip_msg_t original = {0};

        original.buf = (char *)data;
        original.len = size;
        parse_msg(original.buf, original.len, &original);
        free_sip_msg(&original);
    }

    return 0;
}