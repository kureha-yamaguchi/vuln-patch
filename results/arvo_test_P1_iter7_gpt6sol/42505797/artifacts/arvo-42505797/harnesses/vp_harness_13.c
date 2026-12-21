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
#include <limits.h>

extern void *ser_memrmem(const void *b1, const void *b2,
                         size_t len1, size_t len2);
extern char *find_sdp_line_delimiter(char *p, char *plimit, str delimiter);
extern int get_mixed_part_delimiter(str *body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = { };
    static const char marker[2] = { '-', '-' };

    if (size > INT_MAX)
        return 0;

    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /*
     * Search backwards for the final multipart marker, then exercise the
     * delimiter matcher starting there. This also tests a marker with too
     * few bytes remaining for the boundary; the full SDP parse below uses
     * the original, unmodified message.
     */
    if (parse_content_type_hdr(&msg) > 0 && msg.content_type != NULL) {
        str boundary;
        if (get_mixed_part_delimiter(&msg.content_type->body, &boundary) > 0) {
            char *body = get_body(&msg);
            if (body != NULL) {
                size_t offset = (uintptr_t)body - (uintptr_t)msg.buf;
                if (offset <= size && size - offset >= sizeof(marker)) {
                    size_t body_len = size - offset;
                    char *last = ser_memrmem(body, marker, body_len,
                                             sizeof(marker));
                    if (last != NULL)
                        (void)find_sdp_line_delimiter(last, body + body_len,
                                                      boundary);
                }
            }
        }
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}