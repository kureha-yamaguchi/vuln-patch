#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <stddef.h>
#include <stdint.h>

extern char *find_first_sdp_line(char *pstart, char *plimit,
                                 char linechar, char *defptr);
extern char *eat_line(char *buffer, unsigned int len);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    ksr_hname_init_index();
    return 0;
}

/* Keep unrelated Content-Length parsing out of this delimiter-scanning target. */
static int may_contain_content_length(const uint8_t *data, size_t size)
{
    static const char word[] = "length";
    size_t i;

    for (i = 0; i < size; ++i) {
        size_t j;

        if (data[i] == 'l' || data[i] == 'L') {
            j = i + 1;
            while (j < size && (data[j] == ' ' || data[j] == '\t'))
                ++j;
            if (j < size && data[j] == ':')
                return 1;
        }

        if (size - i < sizeof(word) - 1)
            continue;
        for (j = 0; j < sizeof(word) - 1; ++j) {
            unsigned char c = data[i + j];
            if (c >= 'A' && c <= 'Z')
                c = (unsigned char)(c - 'A' + 'a');
            if (c != (unsigned char)word[j])
                break;
        }
        if (j == sizeof(word) - 1)
            return 1;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = {0};
    char *body;
    char *limit;
    char *cursor;
    unsigned int steps;

    if (size == 0 || size > 1024 * 1024 ||
            may_contain_content_length(data, size))
        return 0;

    /* Preserve the reference target's unmodified bytes-to-message mapping. */
    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    body = get_body(&msg);
    limit = msg.buf + msg.len;
    if (body != NULL && body >= msg.buf && body < limit) {
        /*
         * Inspect candidate boundary lines through the SDP line API before
         * asking parse_sdp to scan the multipart delimiter. A missing line
         * is never passed to another scanner.
         */
        cursor = body;
        for (steps = 0; steps < 32 && cursor < limit; ++steps) {
            char *line = find_first_sdp_line(cursor, limit, '-', limit);
            char *next;

            if (line == NULL || line < cursor || line >= limit)
                line = cursor;
            next = eat_line(line, (unsigned int)(limit - line));
            if (next == NULL || next <= line || next > limit)
                break;
            cursor = next;
        }
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}