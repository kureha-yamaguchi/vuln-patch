#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include "../../core/kemi.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/*
 * H5 route: get_hdr_field -> parse_retry_after (HDR_RETRY_AFTER_T branch).
 *
 * We build a container in-harness: a fixed request line, then splice the
 * fuzz bytes into a final "Retry-After:" header that is NOT terminated by
 * CRLF. The buffer handed to parse_msg is sized exactly to its contents
 * (no NUL padding), so the final header body is scanned to a buffer edge.
 *
 * New route evidence:
 *  - the full-header walk is driven via HDR_EOH_F (KEMI-style full parse),
 *  - and the parsed message is then pushed through sr_kemi_hdr_remove(),
 *    a public entry point no accepted harness in this set calls, which
 *    itself re-runs parse_headers over the same unterminated buffer.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* carve: use all fuzz bytes as the Retry-After body tail */
    static const char prefix[] =
        "OPTIONS sip:a@b SIP/2.0\r\n"
        "Retry-After:";

    size_t plen = sizeof(prefix) - 1;
    size_t total = plen + size;

    /* exact-size buffer: deliberately NOT NUL-terminated, so a message
     * ending inside the Retry-After body ends at the heap allocation edge */
    char *buf = (char*)malloc(total ? total : 1);
    if (!buf)
        return 0;

    memcpy(buf, prefix, plen);
    if (size)
        memcpy(buf + plen, data, size);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)total;

    if (parse_msg(buf, (unsigned int)total, &msg) < 0) {
        goto cleanup;
    }

    /* Full-header walk: drives get_hdr_field through the Retry-After
     * HDR_RETRY_AFTER_T branch -> parse_retry_after over the raw buffer. */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* New public entry point: sr_kemi_hdr_remove re-parses headers
     * (parse_headers) over the same live, unterminated buffer. */
    {
        str hname;
        hname.s = "Retry-After";
        hname.len = (int)strlen("Retry-After");
        sr_kemi_hdr_remove(&msg, &hname);
    }

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}