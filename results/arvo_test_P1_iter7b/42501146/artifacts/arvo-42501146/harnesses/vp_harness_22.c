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
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* New route: reach parse_headers(HDR_CONTENTLENGTH_F) through the
 * re-entrant second pass (next=1). adjust_clen and the PoC path both
 * drive the first pass; here we deliberately walk the header loop a
 * second time from msg->unparsed with next=1, so get_hdr_field ->
 * parse_content_length re-scans the same final, unterminated
 * Content-Length header on a non-NUL-padded buffer. This exercises
 * hypothesis H6 (re-entrant parse) which no accepted harness calls. */

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t msg;

    if (size == 0)
        return 0;

    /* Copy the fuzz bytes into a tight heap allocation that is NOT
     * NUL-terminated and NOT padded, so a read past `end` lands in
     * redzone. The fuzzer owns these bytes exactly (PoC-compatible
     * mapping: raw buffer, no length prefix, no re-encoding). */
    char *buf = (char*)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* First deliberately clear the Content-Length parsed flag and
     * re-enter parse_headers with next=1, driving the re-entrant
     * header loop over the same raw buffer. This is the distinct
     * route: next=1 re-walks msg->unparsed. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* Also request end-of-headers on the re-entrant path so the loop
     * keeps scanning to the final (possibly unterminated) header. */
    parse_headers(&msg, HDR_EOH_F, 1);

    /* And a CSeq pass (different header-kind body scanner) over the
     * same re-entrant path, to vary the final-header kind. */
    parse_headers(&msg, HDR_CSEQ_F, 1);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}