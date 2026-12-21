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
        "Via: SIP/2.0/UDP example.org;branch=z9hG4bKx\r\n"
        "L:";
    static const char suffix[] =
        "Contact: <sip:a@example.org>\r\n\r\n";

    const uint8_t *value = data;
    const uint8_t *terminator = data;
    size_t value_len = size;
    size_t terminator_len = size ? 1 : 0;
    size_t i, total, offset;
    char *buf;
    sip_msg_t contact_msg = { };
    sip_msg_t original_msg = { };

    if (size == 0 || size > 4096)
        return 0;

    /*
     * When the input contains a compact Content-Length header, use its
     * trailing bytes as the value and the bytes immediately before its name
     * as the fuzz-controlled separator before Contact. The recorded input
     * supplies both a value and a newline this way.
     */
    for (i = 1; i + 1 < size; ++i) {
        if (data[i] == 'L' && data[i + 1] == ':') {
            value = data + i + 2;
            value_len = size - i - 2;
            terminator = data + i - 1;
            terminator_len = 1;
            if (i >= 2 && data[i - 2] == '\r' && data[i - 1] == '\n') {
                terminator = data + i - 2;
                terminator_len = 2;
            }
        }
    }

    total = sizeof(prefix) - 1 + value_len + terminator_len
          + sizeof(suffix) - 1;
    buf = malloc(total + 1);
    if (buf == NULL)
        return 0;

    offset = 0;
    memcpy(buf + offset, prefix, sizeof(prefix) - 1);
    offset += sizeof(prefix) - 1;
    memcpy(buf + offset, value, value_len);
    offset += value_len;
    memcpy(buf + offset, terminator, terminator_len);
    offset += terminator_len;
    memcpy(buf + offset, suffix, sizeof(suffix) - 1);
    offset += sizeof(suffix) - 1;
    buf[offset] = '\0';

    /* Parse only through Via first; Contact's lazy lookup must scan L:. */
    contact_msg.buf = buf;
    contact_msg.len = (unsigned int)total;
    if (parse_msg(contact_msg.buf, contact_msg.len, &contact_msg) == 0)
        parse_contact_header(&contact_msg);
    free_sip_msg(&contact_msg);
    free(buf);

    /* Preserve the reference target's unmodified bytes-to-API mapping. */
    original_msg.buf = (char *)data;
    original_msg.len = (unsigned int)size;
    parse_msg(original_msg.buf, original_msg.len, &original_msg);
    free_sip_msg(&original_msg);

    return 0;
}