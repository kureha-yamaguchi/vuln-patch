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
    static const char name[] = "Content-Length:";
    size_t start = 0, value_len, header_len;
    char *value, *header;
    struct hdr_field hf = {0};
    int length = 0;
    int terminated;

    if (size == 0 || size > 4096)
        return 0;

    /* The seed's final line is L:3 . Use its value unchanged, while
     * giving get_hdr_field the long-form name assigned to this route. */
    for (size_t i = 0; i < size; ++i) {
        if (data[i] == '\n')
            start = i + 1;
    }
    if (size - start >= 2 &&
            (data[start] == 'L' || data[start] == 'l') &&
            data[start + 1] == ':')
        start += 2;
    value_len = size - start;

    /* Exercise the value parser as a separate entry point first. The
     * seed gets a terminator here; mutations can instead supply its
     * actual, unterminated buffer end. */
    terminated = (data[0] & 1) != 0;
    value = malloc(value_len + (terminated ? 3 : 0) + 1);
    if (!value)
        return 0;
    memcpy(value, data + start, value_len);
    if (terminated)
        memcpy(value + value_len, "\r\nX", 3);
    (void)parse_content_length(value,
            value + value_len + (terminated ? 3 : 0), &length);
    free(value);

    header_len = sizeof(name) - 1 + value_len;
    header = malloc(header_len);
    if (!header)
        return 0;
    memcpy(header, name, sizeof(name) - 1);
    memcpy(header + sizeof(name) - 1, data + start, value_len);

    /* No terminator is included in end unless the fuzz bytes contain it. */
    hf.type = HDR_ERROR_T;
    (void)get_hdr_field(header, header + header_len, &hf);
    clean_hdr_field(&hf);
    free(header);
    return 0;
}