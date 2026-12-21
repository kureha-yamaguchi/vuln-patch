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
#include <limits.h>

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
        "OPTIONS sip:a@localhost SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 127.0.0.1;branch=z9hG4bKfuzz\r\n";
    static const char host[] = "127.0.0.1";
    static const char port[] = "5060";
    const size_t prefix_len = sizeof(prefix) - 1;
    size_t field_offset = 0;
    size_t i;
    sip_msg_t original = {0};

    /* The recorded input's bytes after its first LF are "L:3 ". Keep
     * that entire suffix, including its unterminated final space. */
    for (i = 0; i < size; ++i) {
        if (data[i] == '\n') {
            field_offset = i + 1;
            break;
        }
    }

    if (size - field_offset <= 16384 &&
            size - field_offset <= (size_t)INT_MAX - prefix_len) {
        size_t field_len = size - field_offset;
        size_t wire_len = prefix_len + field_len;
        char *wire = malloc(wire_len ? wire_len : 1);

        if (wire != NULL) {
            sip_msg_t msg = {0};

            memcpy(wire, prefix, prefix_len);
            if (field_len != 0)
                memcpy(wire + prefix_len, data + field_offset, field_len);

            if (build_sip_msg_from_buf(&msg, wire, (int)wire_len, 1U) == 0) {
                struct socket_info send_sock = {0};
                struct dest_info destination = {0};
                unsigned int output_len = 0;
                char *output;

                /* The request builder constructs a Via before translating
                 * Content-Length. It needs an actual, initialized send
                 * socket, not merely a TCP protocol in destination. */
                send_sock.address_str.s = (char *)host;
                send_sock.address_str.len = sizeof(host) - 1;
                send_sock.port_no_str.s = (char *)port;
                send_sock.port_no_str.len = sizeof(port) - 1;
                send_sock.port_no = 5060;
                send_sock.proto = PROTO_TCP;

                destination.proto = PROTO_TCP;
                destination.send_sock = &send_sock;

                output = build_req_buf_from_sip_req(
                        &msg, &output_len, &destination, 0);
                if (output != NULL)
                    pkg_free(output);
            }

            free_sip_msg(&msg);
            free(wire);
        }
    }

    /* Preserve the reference target's unmodified bytes-to-parser mapping. */
    if (size <= UINT_MAX) {
        original.buf = (char *)data;
        original.len = (unsigned int)size;
        parse_msg(original.buf, original.len, &original);
        free_sip_msg(&original);
    }

    return 0;
}