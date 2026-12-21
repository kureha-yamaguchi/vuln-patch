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

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t msg = { };

    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /*
     * Examine the same multipart body from its last "--" marker first.
     * On bodies with multiple markers, scan the preceding portion through
     * the next-delimiter API before parsing the complete SDP message.
     */
    {
        char *body = get_body(&msg);
        int mime = parse_content_type_hdr(&msg);

        if (body != NULL && mime > 0 && msg.content_type != NULL &&
                body >= msg.buf && body <= msg.buf + msg.len) {
            char *end = msg.buf + msg.len;
            char *last_marker = (char *)ser_memrmem(
                    body, "--", (size_t)(end - body), 2);
            str delimiter = {0};

            if (last_marker != NULL && last_marker >= body &&
                    last_marker <= end &&
                    get_mixed_part_delimiter(
                            &msg.content_type->body, &delimiter) > 0 &&
                    delimiter.len > 0 &&
                    (size_t)(last_marker - body) >
                            (size_t)delimiter.len + 2) {
                (void)find_next_sdp_line_delimiter(
                        body, last_marker, delimiter, last_marker);
            }
        }
    }

    /* Preserve the reference target's unmodified bytes-to-SDP mapping. */
    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}