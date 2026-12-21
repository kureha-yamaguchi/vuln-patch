#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

extern int extract_bwidth(str *body, str *bwtype, str *bwwitdth);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t msg = {0};
    str body = {0};
    str bwtype = {0};
    str bandwidth = {0};

    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Probe another SDP parser with the unmodified message body first. */
    body.s = get_body(&msg);
    if (body.s != NULL) {
        body.len = msg.len - (int)(body.s - msg.buf);
        if (body.len > 0)
            extract_bwidth(&body, &bwtype, &bandwidth);
    }

    /* Preserve the reference harness's PoC-to-parse_sdp mapping. */
    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}