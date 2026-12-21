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
    const size_t name_len = sizeof(name) - 1;
    size_t value_offset = 0;
    size_t value_len;
    size_t i;
    char *buf;
    struct hdr_field hdr = {0};
    char *rest;

    /*
     * Treat bytes after the last colon as the header value. This preserves
     * the seed's final value and its exact ending while replacing its compact
     * header name with the standalone long-form name.
     */
    for (i = 0; i < size; ++i) {
        if (data[i] == ':')
            value_offset = i + 1;
    }
    value_len = size - value_offset;
    if (value_len > SIZE_MAX - name_len)
        return 0;

    /* Allocate exactly through the supplied end: no implicit terminator. */
    buf = malloc(name_len + value_len);
    if (buf == NULL)
        return 0;
    memcpy(buf, name, name_len);
    if (value_len != 0)
        memcpy(buf + name_len, data + value_offset, value_len);

    hdr.type = HDR_ERROR_T;
    rest = get_hdr_field(buf, buf + name_len + value_len, &hdr);
    if (rest != NULL)
        clean_hdr_field(&hdr);

    free(buf);
    return 0;
}