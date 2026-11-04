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

/*
 * H6: re-entrant parse_headers (next=1) over the same unterminated buffer.
 *
 * Route (new, not exercised by the accepted set):
 *   LLVMFuzzerTestOneInput
 *     -> parse_msg                              (first-line + HDR_VIA_F)
 *     -> parse_headers(msg, HDR_EOH_F, 0)       (walk to end-of-headers once)
 *     -> parse_headers(msg, HDR_CONTENTLENGTH_F, 1)  <-- next=1 RE-ENTRY
 *         -> get_hdr_field -> parse_content_length
 *
 * The root cause: parse_content_length assumes a readable terminator byte
 * exists beyond `end`. When the fuzzed message ends inside a Content-Length
 * header body, the under-read occurs. By forcing a SECOND, re-entrant pass
 * (next=1) with HDR_CONTENTLENGTH_F we re-walk the same final, unterminated
 * header: a fix that only hardens the first pass, or that relies on prior
 * NUL padding being established, can still crash here.
 *
 * Container is built in the harness: we emit a fixed valid request start
 * line and a Via header (so the first parse_headers(HDR_VIA_F,0) inside
 * parse_msg succeeds and stops at the first Via without consuming the tail),
 * then splice the fuzz bytes as the trailing header region. The fuzzer owns
 * the Content-Length header name and body and can drive the buffer to end
 * inside the number/whitespace of the Content-Length body.
 *
 * Crucially the buffer handed to parse_msg is NOT NUL-terminated beyond
 * msg.len (we allocate exactly len bytes), so the one-past-end read is a
 * real heap-buffer-overflow against ASan, matching the recorded PoC's
 * unpadded-buffer condition.
 */

static int init_done = 0;

/* Fixed container prefix: a minimal SIP request with a Via header so that
 * parse_msg's internal parse_headers(HDR_VIA_F,0) completes and leaves
 * msg->unparsed pointing just past Via, with the fuzzed tail unparsed. */
static const char PREFIX[] =
    "INVITE sip:a@b SIP/2.0\r\n"
    "Via: SIP/2.0/UDP h\r\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!init_done) {
        ksr_hname_init_index();
        init_done = 1;
    }

    /* Require a little room for the fuzzed tail (the header region). */
    if (size == 0)
        return 0;

    size_t plen = sizeof(PREFIX) - 1; /* exclude trailing NUL */
    size_t total = plen + size;

    /* Allocate EXACTLY total bytes so the byte at buf[total] is off the
     * heap allocation -- this is what makes the under-read observable. */
    char *buf = (char *)malloc(total);
    if (!buf)
        return 0;

    memcpy(buf, PREFIX, plen);
    memcpy(buf + plen, data, size);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)total;

    if (parse_msg(buf, (unsigned int)total, &msg) < 0) {
        goto cleanup;
    }

    /* Pass 1: drive the header loop to end-of-headers over the fuzzed tail.
     * This is the "normal" forward walk; it may itself reach a
     * Content-Length header and parse_content_length. */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* Pass 2: RE-ENTRANT parse (next=1). parse_headers clears the requested
     * flag(s) from msg->parsed_flag and re-walks from msg->unparsed. With
     * HDR_CONTENTLENGTH_F this re-enters get_hdr_field -> parse_content_length
     * on the same final, unterminated Content-Length header -- the sibling
     * route H6. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* A third re-entry to exercise the loop once more from unparsed state,
     * stressing any assumption that a single re-entry sufficed. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

cleanup:
    /* free_sip_msg frees parsed structures the library attached to msg,
     * but NOT msg.buf (which we own). */
    free_sip_msg(&msg);
    free(buf);

    return 0;
}