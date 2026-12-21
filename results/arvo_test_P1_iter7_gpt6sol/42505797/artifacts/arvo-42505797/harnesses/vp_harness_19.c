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
    char *body_start;

    if (size > INT_MAX)
        return 0;

    msg.buf = (char *)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Exercise a separate SDP line parser on the same message body first. */
    body_start = get_body(&msg);
    if (body_start != NULL) {
        str body = {0};
        str bwtype = {0};
        str bandwidth = {0};

        body.s = body_start;
        body.len = msg.len - (int)(body_start - msg.buf);
        if (body.len > 0)
            (void)extract_bwidth(&body, &bwtype, &bandwidth);
    }

    /* Preserve the recorded PoC's bytes-to-API mapping and SDP entry path. */
    (void)parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}