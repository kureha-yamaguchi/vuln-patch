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

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = {0};
    char *body_start;

    msg.buf = (char *)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Exercise the SDP media-line parser on the same message body before
     * entering the multipart SDP path. */
    body_start = get_body(&msg);
    if (body_start != NULL &&
            body_start >= msg.buf &&
            body_start < msg.buf + msg.len) {
        str body = {0};
        str media = {0};
        str port = {0};
        str transport = {0};
        str payloads = {0};
        int is_rtp = 0;

        body.s = body_start;
        body.len = (int)(msg.len - (size_t)(body_start - msg.buf));
        extract_media_attr(&body, &media, &port, &transport,
                           &payloads, &is_rtp);
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}