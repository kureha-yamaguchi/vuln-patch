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
#include <string.h>

/* Public SDP helper entry points listed for this checkout. */
char *find_sdp_line(char *p, char *plimit, char linechar);
char *find_next_sdp_line(char *p, char *plimit, char linechar,
                         char *defptr);

/*
 * Admit only messages with a single Content-Type header. In particular,
 * arbitrary mutated Content-Length headers must not reach parse_msg: their
 * parser is outside the SDP bug being investigated.
 */
static int has_only_content_type_header(const uint8_t *data, size_t size)
{
    const uint8_t *first, *second;
    const uint8_t *header;
    size_t remaining, blank;
    static const char long_name[] = "Content-Type:";
    size_t i;

    first = memchr(data, '\n', size);
    if (first == NULL)
        return 0;

    header = first + 1;
    remaining = size - (size_t)(header - data);
    second = memchr(header, '\n', remaining);
    if (second == NULL || memchr(header, '\0', (size_t)(second - header)))
        return 0;

    if ((size_t)(second - header) >= 2 &&
        (header[0] == 'C' || header[0] == 'c') && header[1] == ':') {
        /* The recorded input uses the compact Content-Type header. */
    } else {
        if ((size_t)(second - header) < sizeof(long_name) - 1)
            return 0;
        for (i = 0; i < sizeof(long_name) - 1; ++i) {
            unsigned char c = header[i];
            unsigned char expected = (unsigned char)long_name[i];
            if (c >= 'A' && c <= 'Z')
                c = (unsigned char)(c - 'A' + 'a');
            if (expected >= 'A' && expected <= 'Z')
                expected = (unsigned char)(expected - 'A' + 'a');
            if (c != expected)
                return 0;
        }
    }

    blank = (size_t)(second - data) + 1;
    if (blank >= size)
        return 0;
    if (data[blank] == '\n')
        ++blank;
    else if (data[blank] == '\r' && blank + 1 < size &&
             data[blank + 1] == '\n')
        blank += 2;
    else
        return 0;

    return blank < size;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = { };
    char *body, *end, *line;

    if (size > 1024 * 1024 || !has_only_content_type_header(data, size))
        return 0;

    /* Preserve the reference target's unmodified bytes-to-message mapping. */
    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    body = get_body(&msg);
    if (body != NULL && body >= msg.buf && body <= msg.buf + msg.len) {
        end = msg.buf + msg.len;

        /* Exercise the sibling SDP line-search route on the parsed body
         * before entering the multipart delimiter scanner. */
        line = find_sdp_line(body, end, '-');
        if (line != NULL && line >= body && line < end)
            (void)find_next_sdp_line(line, end, '-', end);
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}