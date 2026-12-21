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

/* The OSS-Fuzz core library does not link the mangler module. Compile its
 * actual implementation into this target rather than substituting a stub. */
#include "../../modules/mangler/utils.c"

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
        "Via: SIP/2.0/UDP host.example;branch=z9hG4bK123\r\n"
        "L:";
    const uint8_t *value = data;
    size_t value_len = size;
    size_t i;
    size_t prefix_len = sizeof(prefix) - 1;
    char *buf;
    sip_msg_t msg = {0};
    sip_msg_t original = {0};

    if (size > 4096)
        return 0;

    /* The recorded seed ends in L:3 . Keep its entire value, including
     * trailing whitespace, at the end of the allocated SIP buffer. */
    for (i = 0; i + 1 < size; ++i) {
        if ((data[i] == 'L' || data[i] == 'l') && data[i + 1] == ':') {
            value = data + i + 2;
            value_len = size - i - 2;
        }
    }

    buf = malloc(prefix_len + value_len);
    if (buf == NULL)
        return 0;
    memcpy(buf, prefix, prefix_len);
    if (value_len != 0)
        memcpy(buf + prefix_len, value, value_len);

    msg.buf = buf;
    msg.len = prefix_len + value_len;
    if (parse_msg(msg.buf, msg.len, &msg) == 0)
        patch_content_length(&msg, 0);
    free_sip_msg(&msg);
    free(buf);

    /* Preserve the reference target's direct bytes-to-parser mapping. */
    original.buf = (char *)data;
    original.len = size;
    parse_msg(original.buf, original.len, &original);
    free_sip_msg(&original);

    return 0;
}