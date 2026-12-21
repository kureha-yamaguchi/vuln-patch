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

int patch_content_length(struct sip_msg *msg, unsigned int newValue);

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
        "Via: SIP/2.0/UDP a.example;branch=z9hG4bK-a\r\n"
        "L:";
    const size_t prefix_len = sizeof(prefix) - 1;
    size_t value_start = 0;
    size_t i, value_len, msg_len;
    char *buf;
    sip_msg_t routed = {0};
    sip_msg_t original = {0};

    if (size == 0 || size > 65536)
        return 0;

    /* The recorded seed ends in L:3 . Use its value, including the
     * unterminated trailing space, as the final bytes of this message. */
    for (i = 0; i + 1 < size; ++i) {
        if ((data[i] == 'L' || data[i] == 'l') && data[i + 1] == ':')
            value_start = i + 2;
    }

    value_len = size - value_start;
    msg_len = prefix_len + value_len;
    buf = malloc(msg_len);
    if (buf == NULL)
        return 0;

    memcpy(buf, prefix, prefix_len);
    memcpy(buf + prefix_len, data + value_start, value_len);

    routed.buf = buf;
    routed.len = msg_len;
    if (parse_msg(routed.buf, routed.len, &routed) == 0)
        (void)patch_content_length(&routed, 1u);

    free_sip_msg(&routed);
    free(buf);

    /* Preserve the reference target's unmodified bytes-to-API mapping. */
    original.buf = (char *)data;
    original.len = size;
    (void)parse_msg(original.buf, original.len, &original);
    free_sip_msg(&original);

    return 0;
}