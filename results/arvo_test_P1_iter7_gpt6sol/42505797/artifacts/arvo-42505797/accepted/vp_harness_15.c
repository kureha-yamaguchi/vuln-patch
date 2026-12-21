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
#include <limits.h>

/* Keep mutations of Content-Length out of parse_msg: that is a separate bug. */
static int has_content_length_name(const uint8_t *data, size_t size)
{
    static const char name[] = "content-length";
    size_t i, j;

    for (i = 0; i < size; ++i) {
        if (i + sizeof(name) - 1 <= size) {
            for (j = 0; j < sizeof(name) - 1; ++j) {
                if ((data[i + j] | 0x20) != (uint8_t)name[j])
                    break;
            }
            if (j == sizeof(name) - 1)
                return 1;
        }

        /* Also exclude the compact SIP Content-Length header, L:. */
        if ((data[i] | 0x20) == 'l') {
            j = i + 1;
            while (j < size && (data[j] == ' ' || data[j] == '\t'))
                ++j;
            if (j < size && data[j] == ':')
                return 1;
        }
    }
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = {0};
    str boundary_field = { "boundary=", 9 };
    str extracted = {0};

    if (size > 65536 || size > INT_MAX ||
            has_content_length_name(data, size))
        return 0;

    /* Preserve the reference target's direct bytes-to-message mapping. */
    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Exercise another SDP helper on the parsed header before the anchor. */
    if (parse_content_type_hdr(&msg) > 0 && msg.content_type != NULL)
        extract_field(&msg.content_type->body, &extracted, boundary_field);

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}