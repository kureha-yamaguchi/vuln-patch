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

static void probe_contact(const uint8_t *value, size_t value_len,
                          int include_contact)
{
    static const char prefix[] =
        "INVITE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP host.example;branch=z9hG4bK-1\r\n"
        "L:";
    static const char suffix[] =
        "\r\nContact: <sip:a@b>\r\n\r\n";

    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = include_contact ? sizeof(suffix) - 1 : 0;
    const size_t len = prefix_len + value_len + suffix_len;
    sip_msg_t msg = {0};
    char *buf = malloc(len);

    if (!buf)
        return;

    memcpy(buf, prefix, prefix_len);
    memcpy(buf + prefix_len, value, value_len);
    if (include_contact)
        memcpy(buf + prefix_len + value_len, suffix, suffix_len);

    msg.buf = buf;
    msg.len = (unsigned int)len;

    /* parse_msg stops at Via; Contact lookup must scan the intervening L:. */
    if (parse_msg(msg.buf, msg.len, &msg) == 0)
        parse_contact_header(&msg);

    free_sip_msg(&msg);
    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *value = data;
    size_t value_len = size;
    size_t i;

    if (size > 4096)
        return 0;

    /* Preserve the recorded seed's trailing "L:3 " as a fuzzable L: value. */
    for (i = 0; i + 1 < size; ++i) {
        if (data[i] == 'L' && data[i + 1] == ':') {
            value = data + i + 2;
            value_len = size - i - 2;
        }
    }

    /* First exercise lookup with a real Contact after the controlled field. */
    probe_contact(value, value_len, 1);

    /* Then seek Contact with the buffer ending inside that same field. */
    probe_contact(value, value_len, 0);

    /* Retain the reference target's unmodified bytes-to-API mapping. */
    {
        sip_msg_t original = {0};
        original.buf = (char *)data;
        original.len = (unsigned int)size;
        parse_msg(original.buf, original.len, &original);
        free_sip_msg(&original);
    }

    return 0;
}