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

/* Avoid the unrelated Content-Length parser while leaving the SDP body intact. */
static int has_possible_length_header(const uint8_t *data, size_t size)
{
    size_t pos = 0;

    while (pos < size) {
        size_t end = pos;
        size_t i;

        while (end < size && data[end] != '\r' && data[end] != '\n')
            end++;

        if (end == pos)
            return 0; /* End of headers. */

        /* Both "Content-Length" and compact "l" contain an L in the name. */
        for (i = pos; i < end && data[i] != ':'; i++) {
            if (data[i] == 'l' || data[i] == 'L')
                return 1;
        }

        pos = end;
        if (pos < size && data[pos] == '\r')
            pos++;
        if (pos < size && data[pos] == '\n')
            pos++;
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
    sip_msg_t msg = { };
    char *buf;
    char *end;
    char *marker;

    if (size < 4 || size > 65536 || has_possible_length_header(data, size))
        return 0;

    buf = (char *)data;
    end = buf + size;

    /*
     * Exercise the SDP line-search entry point on the original bytes.
     * Its result selects a multipart marker for the sibling scanner below.
     */
    marker = find_next_sdp_line(buf, end, '-', end);

    msg.buf = buf;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    if (marker != NULL && marker >= buf && marker < end &&
            end - marker >= 4) {
        char *body_start = get_body(&msg);

        if (body_start != NULL && body_start >= buf &&
                body_start <= marker) {
            int mime = parse_content_type_hdr(&msg);

            if (mime > 0 &&
                    ((unsigned int)mime >> 16) == TYPE_MULTIPART &&
                    (mime & 0x00ff) == SUBTYPE_MIXED &&
                    msg.content_type != NULL) {
                str delimiter = { };

                if (get_mixed_part_delimiter(
                            &msg.content_type->body, &delimiter) > 0 &&
                        delimiter.len > 0 &&
                        (size_t)delimiter.len <=
                            (size_t)(end - marker) - 2) {
                    /* Search after this complete marker for a sibling one. */
                    find_next_sdp_line_delimiter(
                            marker, end, delimiter, end);
                }
            }
        }
    }

    /* Preserve the reference harness's direct, unmodified PoC mapping. */
    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}