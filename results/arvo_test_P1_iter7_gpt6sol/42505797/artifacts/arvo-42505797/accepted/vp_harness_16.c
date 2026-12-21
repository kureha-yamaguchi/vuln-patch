#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <limits.h>
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t orig_inv = { };
    str body = { };
    str mediaip = { };
    int pf = 0;
    char line[] = "c=";

    if (size > INT_MAX)
        return 0;

    orig_inv.buf = (char *)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0)
        goto cleanup;

    /* Examine the parsed message body through a separate SDP entry point
     * before the anchored multipart parse. */
    body.s = get_body(&orig_inv);
    if (body.s != NULL) {
        ptrdiff_t offset = body.s - orig_inv.buf;
        if (offset >= 0 && (size_t)offset <= size) {
            body.len = (int)(size - (size_t)offset);
            extract_mediaip(&body, &mediaip, &pf, line);
        }
    }

    parse_sdp(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}