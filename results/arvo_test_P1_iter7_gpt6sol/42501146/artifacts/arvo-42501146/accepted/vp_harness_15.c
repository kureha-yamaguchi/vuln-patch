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
        "INVITE sip:a@example.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP example.org;branch=z9hG4bKfuzz\r\n"
        "Content-Length: 0\r\n"
        "To: <sip:b@example.org>\r\n"
        "Content-Length:";
    const uint8_t *value = data;
    size_t value_len = size;
    size_t i, len;
    char *buf;
    sip_msg_t msg = { };
    sip_msg_t original = { };
    unsigned retry_after = 0;
    int retry_error = 0;

    if (size < 2 || size > 4096)
        return 0;

    /* The seed's compact L: header supplies the value, including its
     * trailing space. Mutations can change every byte through the boundary. */
    for (i = 0; i + 1 < size; i++) {
        if ((data[i] == 'L' || data[i] == 'l') && data[i + 1] == ':') {
            value = data + i + 2;
            value_len = size - i - 2;
        }
    }

    /* Exercise another real header-value parser on the same bounded bytes
     * before the Content-Length rescan. */
    if (value_len != 0)
        (void)parse_retry_after((char *)value,
                (const char *)value + value_len,
                &retry_after, &retry_error);

    len = sizeof(prefix) - 1 + value_len;
    buf = malloc(len);
    if (buf != NULL) {
        memcpy(buf, prefix, sizeof(prefix) - 1);
        memcpy(buf + sizeof(prefix) - 1, value, value_len);

        msg.buf = buf;
        msg.len = (unsigned int)len;
        if (parse_msg(msg.buf, msg.len, &msg) >= 0 &&
                parse_headers(&msg, HDR_CONTENTLENGTH_F, 0) >= 0) {
            /* Parse past the first, valid length, then clear its parsed flag
             * and scan the unterminated long-form length in next mode. */
            (void)parse_to_header(&msg);
            (void)parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);
        }
        free_sip_msg(&msg);
        free(buf);
    }

    /* Preserve the reference harness's unmodified bytes-to-API mapping. */
    original.buf = (char *)data;
    original.len = (unsigned int)size;
    if (parse_msg(original.buf, original.len, &original) >= 0)
        (void)parse_headers(&original, HDR_CONTENTLENGTH_F, 1);
    free_sip_msg(&original);
    return 0;
}