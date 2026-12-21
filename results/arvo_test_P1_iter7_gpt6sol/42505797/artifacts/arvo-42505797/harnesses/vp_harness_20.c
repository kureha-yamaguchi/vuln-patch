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

extern int extract_sendrecv_mode(str *body, str *sendrecv_mode,
                                 int *is_on_hold);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = { };
    char *body;

    msg.buf = (char *)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Parse the same message body through another SDP helper before the
     * multipart parser examines its boundary. */
    body = get_body(&msg);
    if (body != NULL) {
        str body_view;
        str mode = { };
        int is_on_hold = 0;

        body_view.s = body;
        body_view.len = msg.len - (int)(body - msg.buf);
        extract_sendrecv_mode(&body_view, &mode, &is_on_hold);
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}