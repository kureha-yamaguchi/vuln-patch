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

/* The mangler module is not linked into this OSS-Fuzz target. Compile its
 * real implementation here rather than substituting for its public API. */
#include "../../src/modules/mangler/utils.c"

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
        "Via: SIP/2.0/UDP host;branch=z9hG4bK123\r\n"
        "L:";
    const size_t prefix_len = sizeof(prefix) - 1;
    size_t value_start = 0;
    size_t value_len;
    size_t msg_len;
    char *buf;
    sip_msg_t msg = {0};
    sip_msg_t raw = {0};
    struct msg_start first_line = {0};

    if (size == 0 || size > 8192 || size > UINT_MAX)
        return 0;

    /* Exercise the standalone first-line entry point on the original bytes
     * before parsing the constructed Content-Length variant. */
    parse_first_line((char *)data, (unsigned int)size, &first_line);

    /* Preserve every byte following the last compact header name. For the
     * recorded seed this selects "3 " without adding a line terminator. */
    for (size_t i = 0; i + 1 < size; ++i) {
        if ((data[i] == 'L' || data[i] == 'l') && data[i + 1] == ':')
            value_start = i + 2;
    }
    value_len = size - value_start;
    msg_len = prefix_len + value_len;

    /* Allocate exactly the length supplied to the parser: a missing header
     * terminator must remain missing at the buffer boundary. */
    buf = malloc(msg_len);
    if (buf != NULL) {
        memcpy(buf, prefix, prefix_len);
        memcpy(buf + prefix_len, data + value_start, value_len);

        msg.buf = buf;
        msg.len = (unsigned int)msg_len;
        if (parse_msg(msg.buf, msg.len, &msg) == 0)
            patch_content_length(&msg, 3);

        free_sip_msg(&msg);
        free(buf);
    }

    /* Retain the reference harness's unchanged bytes-to-parse_msg mapping. */
    raw.buf = (char *)data;
    raw.len = (unsigned int)size;
    parse_msg(raw.buf, raw.len, &raw);
    free_sip_msg(&raw);
    return 0;
}