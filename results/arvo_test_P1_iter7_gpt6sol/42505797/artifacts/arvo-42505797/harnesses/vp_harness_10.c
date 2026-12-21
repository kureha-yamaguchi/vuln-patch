#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t msg = { };
    char *body;
    char *limit;
    char *line;

    msg.buf = (char *)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Exercise the SDP line scanners on the multipart body before parsing it.
     * The anchored parse_sdp call still receives the unmodified input. */
    body = get_body(&msg);
    limit = msg.buf + msg.len;
    if (body != NULL && body > msg.buf && body <= limit
            && limit - body >= 2) {
        line = find_sdp_line(body, limit, '-');
        if (line == NULL || line < body || line > limit
                || limit - line < 2)
            line = body;
        (void)find_next_sdp_line(line, limit, '-', limit);
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}