#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *end, *first_line_end, *header, *header_end, *cr;
    sip_msg_t msg = { };

    if (size < 8 || size > 32768)
        return 0;

    /*
     * Keep the original bytes-to-message mapping, but admit only one
     * Content-Type header. In particular, do not feed a fuzzed
     * Content-Length header to parse_msg.
     */
    end = data + size;
    first_line_end = memchr(data, '\n', size);
    if (first_line_end == NULL || first_line_end + 1 >= end)
        return 0;

    cr = memchr(data, '\r', (size_t)(first_line_end - data));
    if (cr != NULL && cr != first_line_end - 1)
        return 0;

    header = first_line_end + 1;
    header_end = memchr(header, '\n', (size_t)(end - header));
    if (header_end == NULL || header_end - header < 2)
        return 0;
    if ((header[0] != 'C' && header[0] != 'c') || header[1] != ':')
        return 0;

    cr = memchr(header, '\r', (size_t)(header_end - header));
    if (cr != NULL && cr != header_end - 1)
        return 0;

    /* The next line must be empty; everything after it is body data. */
    if (header_end + 1 >= end)
        return 0;
    if (header_end[1] == '\r') {
        if (header_end + 2 >= end || header_end[2] != '\n')
            return 0;
    } else if (header_end[1] != '\n') {
        return 0;
    }

    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /*
     * Exercise the SDP line-scanning entry points on the same body
     * before the anchored multipart parse. Mutated multipart bodies
     * containing media lines also exercise the next-line scan.
     */
    {
        char *body = get_body(&msg);
        if (body != NULL) {
            char *limit = msg.buf + msg.len;
            if (body >= msg.buf && body <= limit) {
                char *media = find_first_sdp_line(body, limit, 'm', limit);
                if (media < limit && limit - media >= 2)
                    (void)find_next_sdp_line(media, limit, 'm', limit);
            }
        }
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}