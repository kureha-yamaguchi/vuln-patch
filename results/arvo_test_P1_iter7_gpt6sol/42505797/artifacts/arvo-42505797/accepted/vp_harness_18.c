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

extern int extract_ptime(str *body, str *ptime);

/* Keep Content-Length parsing out of this SDP delimiter target. */
static int has_content_length_name(const uint8_t *data, size_t size)
{
    static const char name[] = "content-length";

    for (size_t i = 0; i < size; ++i) {
        if (size - i >= sizeof(name) - 1) {
            size_t j;
            for (j = 0; j < sizeof(name) - 1; ++j) {
                unsigned char c = data[i + j];
                if (c >= 'A' && c <= 'Z')
                    c = (unsigned char)(c + ('a' - 'A'));
                if (c != (unsigned char)name[j])
                    break;
            }
            if (j == sizeof(name) - 1)
                return 1;
        }

        /* Also exclude the compact SIP Content-Length header, "l:". */
        if (data[i] == 'l' || data[i] == 'L') {
            size_t j = i + 1;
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
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t orig_inv = {0};

    if (size == 0 || size > 16384 || has_content_length_name(data, size))
        return 0;

    /* Preserve the reference target's exact bytes-to-message mapping. */
    orig_inv.buf = (char *)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0)
        goto cleanup;

    /* Exercise a separate SDP body parser on the same parsed message first. */
    {
        char *start = get_body(&orig_inv);
        if (start != NULL) {
            size_t offset = (size_t)(start - orig_inv.buf);
            if (offset <= size && offset < size) {
                str body = {0};
                str ptime = {0};
                body.s = start;
                body.len = (int)(size - offset);
                (void)extract_ptime(&body, &ptime);
            }
        }
    }

    parse_sdp(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}