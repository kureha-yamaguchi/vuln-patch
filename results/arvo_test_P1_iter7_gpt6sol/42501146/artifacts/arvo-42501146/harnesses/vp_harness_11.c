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
#include <limits.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "INVITE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP host;branch=z9hG4bK1\r\n"
        "L:";
    static const char suffix[] =
        "\r\nContact: <sip:a@b>\r\n\r\n";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = sizeof(suffix) - 1;
    size_t field_start = 0;
    size_t field_len;
    size_t short_len;
    size_t full_len;
    char *buf;
    sip_msg_t msg = {0};
    sip_msg_t orig_inv = {0};

    if (size == 0 ||
            size > (size_t)UINT_MAX - prefix_len - suffix_len)
        return 0;

    /* The recorded seed ends in "L:3 ". Preserve its value and final
     * whitespace, while allowing mutations to change every value byte. */
    for (size_t i = size; i != 0; --i) {
        if (data[i - 1] == ':') {
            field_start = i;
            break;
        }
    }
    field_len = size - field_start;
    short_len = prefix_len + field_len;
    full_len = short_len + suffix_len;

    /* A complete message makes Contact lookup scan past the fuzzed
     * Content-Length header to the Contact header. */
    buf = malloc(full_len);
    if (buf != NULL) {
        memcpy(buf, prefix, prefix_len);
        memcpy(buf + prefix_len, data + field_start, field_len);
        memcpy(buf + short_len, suffix, suffix_len);

        msg.buf = buf;
        msg.len = full_len;
        if (parse_msg(msg.buf, msg.len, &msg) == 0)
            parse_contact_header(&msg);
        free_sip_msg(&msg);
        free(buf);
    }

    /* Give the same lazy Contact lookup a buffer ending immediately
     * after the fuzzed value, with no implicit terminator beyond end. */
    buf = malloc(short_len);
    if (buf != NULL) {
        memcpy(buf, prefix, prefix_len);
        memcpy(buf + prefix_len, data + field_start, field_len);

        memset(&msg, 0, sizeof(msg));
        msg.buf = buf;
        msg.len = short_len;
        if (parse_msg(msg.buf, msg.len, &msg) == 0)
            parse_contact_header(&msg);
        free_sip_msg(&msg);
        free(buf);
    }

    /* Retain the reference target's direct bytes-to-parser mapping. */
    orig_inv.buf = (char *)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) == 0)
        parse_contact_header(&orig_inv);
    free_sip_msg(&orig_inv);

    return 0;
}