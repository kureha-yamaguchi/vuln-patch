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

static unsigned char ascii_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

/* Keep Content-Length parsing out of this SDP-focused target. */
static int has_content_length_name(const uint8_t *data, size_t size)
{
    static const char name[] = "content-length";
    size_t i, j;

    for (i = 0; i < size; ++i) {
        if (size - i >= sizeof(name) - 1) {
            for (j = 0; j < sizeof(name) - 1; ++j) {
                if (ascii_lower(data[i + j]) != (unsigned char)name[j])
                    break;
            }
            if (j == sizeof(name) - 1)
                return 1;
        }

        /* Also exclude the compact SIP Content-Length header, l:. */
        if (ascii_lower(data[i]) == 'l') {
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
    sip_msg_t orig_inv = { };
    str body = { };
    str rtcp = { };
    char *body_start;

    if (size > 4096 || has_content_length_name(data, size))
        return 0;

    /* Preserve the reference target's raw bytes-to-message mapping. */
    orig_inv.buf = (char *)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0)
        goto cleanup;

    /*
     * Exercise another SDP-body parser on the same message body before
     * entering the mixed-content delimiter path.
     */
    body_start = get_body(&orig_inv);
    if (body_start != NULL &&
            body_start >= orig_inv.buf &&
            body_start <= orig_inv.buf + orig_inv.len) {
        body.s = body_start;
        body.len = (int)(orig_inv.len - (size_t)(body_start - orig_inv.buf));
        if (body.len > 0)
            extract_rtcp(&body, &rtcp);
    }

    parse_sdp(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}