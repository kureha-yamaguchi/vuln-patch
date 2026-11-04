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

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/* Build a SIP request whose FINAL header is a Retry-After header that
 * ends exactly at the buffer boundary with no CRLF terminator, so the
 * number-scanning helper (parse_retry_after, sibling of
 * parse_content_length) is forced to inspect bytes right up to `end`
 * on a non-NUL-terminated heap buffer. The fuzzer mutates the numeric
 * and trailing bytes carved from `data`. */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* carve a small tail of fuzz bytes to become the Retry-After body */
    const char *prefix = "OPTIONS sip:a@b SIP/2.0\r\nRetry-After:";

    size_t plen = strlen(prefix);

    /* bound the spliced body so we stay fast */
    size_t body = size;
    if (body > 32) body = 32;

    /* Buffer is allocated to EXACTLY prefix+body bytes: NO NUL, NO CRLF.
     * ASAN therefore poisons the byte at msg_len, so any read at or past
     * `end` is caught. This is the whole point of the H5 route. */
    size_t msg_len = plen + body;

    char *buf = (char *)malloc(msg_len ? msg_len : 1);
    if (!buf) return 0;

    memcpy(buf, prefix, plen);
    if (body) memcpy(buf + plen, data, body);

    char *end = buf + msg_len;

    /* ---- Oracle route: call the number-scanning sibling DIRECTLY on the
     * unterminated body, mirroring the get_hdr_field HDR_RETRY_AFTER_T
     * switch arm, and assert the contract any correct parser must keep:
     * on success it must NOT return a pointer beyond `end`. A fix that
     * merely stops the crash but still walks past the terminator would
     * fail this relation. ---- */
    {
        char *bodystart = buf + plen;
        if (bodystart <= end) {
            unsigned after = 0;
            int err = 0;
            char *r = parse_retry_after(bodystart, end, &after, &err);
            if (!err && r) {
                if (r > end) {
                    fprintf(stderr,
                        "[oracle:retry_after_overrun] parser returned ptr "
                        "past end (r-end=%ld)\n", (long)(r - end));
                    abort();
                }
            }
        }
    }

    /* ---- Main route: drive the same bytes through the full header walk.
     * HDR_EOH_F forces parse_headers to iterate every header to the end
     * of buffer, so get_hdr_field reaches the Retry-After arm (and, on a
     * message with a Content-Length-like tail, parse_content_length) over
     * the same unpadded buffer. This is the anchored call that reproduces
     * the region crash on the vulnerable build; on the fixed build the
     * whole harness runs and the fuzzer explores from here. ---- */
    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)msg_len;

    if (parse_msg(msg.buf, msg.len, &msg) >= 0) {
        parse_headers(&msg, HDR_EOH_F, 0);
        /* re-entrant second pass requesting the Retry-After flag explicitly */
        parse_headers(&msg, HDR_RETRYAFTER_F, 1);
    }

    free_sip_msg(&msg);
    free(buf);
    return 0;
}