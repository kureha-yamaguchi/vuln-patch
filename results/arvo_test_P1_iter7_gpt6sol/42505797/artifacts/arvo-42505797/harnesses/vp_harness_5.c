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

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = {0};
    char *body;

    if (size > INT_MAX)
        return 0;

    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /*
     * Independently parse the input's Content-Type header through the SDP
     * MIME-header parser before parsing its multipart body.
     */
    body = get_body(&msg);
    if (body != NULL && msg.content_type != NULL) {
        char *header = msg.content_type->name.s;
        char *end = msg.buf + msg.len;

        if (header != NULL &&
            header >= msg.buf && header < body &&
            body <= end) {
            struct hdr_field part_header = {0};
            get_sdp_hdr_field(header, body, &part_header);
        }
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}