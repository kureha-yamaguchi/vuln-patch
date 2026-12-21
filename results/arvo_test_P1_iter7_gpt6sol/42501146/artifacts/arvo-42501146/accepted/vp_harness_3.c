#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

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
        "INVITE sip:a@example.com SIP/2.0\r\n"
        "Via: SIP/2.0/UDP example.com;branch=z9hG4bK1\r\n"
        "L:";
    static const char contact[] =
        "\r\nContact: <sip:a@example.com>\r\n\r\n";

    const uint8_t *value = data;
    size_t value_len = size;
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t contact_len = sizeof(contact) - 1;
    char *buf;
    sip_msg_t msg = { };
    sip_msg_t orig_inv = { };
    size_t i;

    if (size > 4096)
        return 0;

    /* Preserve the seed's final L: value while allowing mutations to
     * change every byte of that value, including its terminator. */
    for (i = 0; i + 1 < size; ++i) {
        if (data[i] == 'L' && data[i + 1] == ':') {
            value = data + i + 2;
            value_len = size - i - 2;
        }
    }

    /* First exercise a Contact lookup with Contact after the controlled
     * Content-Length. */
    buf = malloc(prefix_len + value_len + contact_len);
    if (buf != NULL) {
        memcpy(buf, prefix, prefix_len);
        memcpy(buf + prefix_len, value, value_len);
        memcpy(buf + prefix_len + value_len, contact, contact_len);

        msg.buf = buf;
        msg.len = prefix_len + value_len + contact_len;
        if (parse_msg(msg.buf, msg.len, &msg) == 0)
            parse_contact_header(&msg);
        free_sip_msg(&msg);
        free(buf);
    }

    /* A second Contact lookup scans the same value with the supplied
     * buffer ending immediately after it, including any trailing space. */
    buf = malloc(prefix_len + value_len);
    if (buf != NULL) {
        memcpy(buf, prefix, prefix_len);
        memcpy(buf + prefix_len, value, value_len);

        msg = (sip_msg_t){ };
        msg.buf = buf;
        msg.len = prefix_len + value_len;
        if (parse_msg(msg.buf, msg.len, &msg) == 0)
            parse_contact_header(&msg);
        free_sip_msg(&msg);
        free(buf);
    }

    /* Retain the reference target's unmodified bytes-to-parse_msg mapping. */
    orig_inv.buf = (char *)data;
    orig_inv.len = size;
    parse_msg(orig_inv.buf, orig_inv.len, &orig_inv);
    free_sip_msg(&orig_inv);

    return 0;
}