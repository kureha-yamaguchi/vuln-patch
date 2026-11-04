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

/*
 * H4 route: emulate sr_kemi_hdr_insert's parse behavior.
 *
 * sr_kemi_hdr_insert() is static in kemi.c (not linkable), but its
 * defining action on the untrusted buffer is:
 *     parse_headers(msg, HDR_EOH_F, 0)
 * i.e. a FULL walk of every header down to end-of-headers.  The
 * reference harness only ever requests HDR_TO_F (stops at the first
 * To header) and HDR_VIA_F (via parse_msg), so it may never walk a
 * trailing Content-Length header that sits AFTER the To/Via headers.
 *
 * By requesting HDR_EOH_F on the live, non-NUL-terminated buffer we
 * drive get_hdr_field -> parse_content_length over a message whose
 * final, unterminated header is Content-Length -- the exact
 * under-read the crash report describes, reached through the KEMI
 * full-header-parse path rather than the reference generic path.
 *
 * The container (request line) is emitted here so the fuzzer starts
 * inside the right dialect; the fuzz bytes become the header block so
 * mutations can vary the terminator, the header name (compact 'l:' /
 * long 'Content-Length:') and whether the buffer ends mid-body.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Fixed request line + minimal mandatory headers to let parse_msg
     * accept the message and reach the header loop; the fuzz payload is
     * appended as additional header bytes. */
    static const char prefix[] =
        "INVITE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP h\r\n";

    size_t plen = sizeof(prefix) - 1;
    size_t total = plen + size;

    /* Build the message in an exact-sized (non over-allocated, non
     * NUL-padded) heap buffer so ASan can observe reads past end -- the
     * parser receives [buf, buf+len) and must never touch buf[len]. */
    char *buf = (char *)malloc(total ? total : 1);
    if (!buf)
        return 0;

    memcpy(buf, prefix, plen);
    if (size)
        memcpy(buf + plen, data, size);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)total;

    /* parse_msg does the first-line + first Via walk (HDR_VIA_F). */
    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE (H4): full-header parse exactly as sr_kemi_hdr_insert
     * requests it.  This walks every header -- including a trailing,
     * unterminated Content-Length header -- which the reference
     * harness's HDR_TO_F / HDR_VIA_F walks may stop short of. */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* Also explicitly request the Content-Length flag, the other flag
     * sr_kemi callers combine; this forces the loop to keep walking if
     * EOH was reached before Content-Length was resolved. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

    /* Re-entrant pass (next=1) over the same final, unterminated
     * header, mirroring repeated KEMI header operations on one msg. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}