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
    size_t offset = 0;
    size_t value_len;
    size_t frame_len;
    char *frame;
    sip_msg_t msg = {0};
    sip_msg_t original = {0};
    str name;
    str body;

    /* The recorded input contains a trailing L: field. Retain its value
     * verbatim, including any final whitespace and the exact buffer end. */
    for (size_t i = 0; i + 2 < size; ++i) {
        if (data[i] == '\n' &&
            (data[i + 1] == 'L' || data[i + 1] == 'l') &&
            data[i + 2] == ':') {
            offset = i + 3;
            break;
        }
    }

    value_len = size - offset;
    if (size <= UINT_MAX - (sizeof(prefix) - 1)) {
        frame_len = sizeof(prefix) - 1 + value_len;
        frame = (char *)malloc(frame_len);
        if (frame != NULL) {
            memcpy(frame, prefix, sizeof(prefix) - 1);
            if (value_len != 0)
                memcpy(frame + sizeof(prefix) - 1, data + offset, value_len);

            msg.buf = frame;
            msg.len = (unsigned int)frame_len;
            if (parse_msg(msg.buf, msg.len, &msg) == 0) {
                name.s = (char *)"X-Fuzz-Inserted";
                name.len = sizeof("X-Fuzz-Inserted") - 1;
                body.s = (char *)"ok";
                body.len = sizeof("ok") - 1;
                sr_hdr_add(&msg, &name, &body);
            }
            free_sip_msg(&msg);
            free(frame);
        }
    }

    /* Preserve the reference target's unmodified bytes-to-parser mapping. */
    original.buf = (char *)data;
    original.len = size;
    parse_msg(original.buf, original.len, &original);
    free_sip_msg(&original);
    return 0;
}