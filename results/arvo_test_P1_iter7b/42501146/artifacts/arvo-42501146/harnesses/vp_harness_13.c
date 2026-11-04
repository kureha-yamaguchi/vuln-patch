#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include "../../core/receive.h"
#include "../../core/ip_addr.h"
#include "../../core/globals.h"

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!inited) {
        ksr_hname_init_index();
        inited = 1;
    }

    /* Build the H1 variant container in-harness:
     *   - a parseable SIP request first line so parse_first_line yields
     *     SIP_REQUEST and parse_msg walks into parse_headers;
     *   - fuzz bytes spliced in between so libFuzzer can mutate the
     *     header region freely;
     *   - a Content-Length-ish header ('L:' <digits>) made the LAST header
     *     whose body is terminated by a bare '\r' at end-of-buffer and no
     *     trailing '\n' --> parse_content_length's terminator check does
     *     *(p++)!='\n' after a '\r' that is end[-1], reading end[0] past
     *     the allocation.
     *
     * The whole message is placed in a tight malloc buffer (NO NUL padding)
     * so the under-read is a genuine heap-buffer-overflow, and fed through
     * receive_msg(), a public entry point no accepted harness exercises.
     */

    static const char fline[] = "OPTIONS sip:a@b SIP/2.0\r\n";
    static const char tail[]  = "\r\nL:";   /* CRLF to end any fuzz line, then compact Content-Length */

    size_t flen = sizeof(fline) - 1;
    size_t tlen = sizeof(tail) - 1;

    /* Carve the Content-Length body digits from the fuzz tail bytes so the
     * fuzzer controls them; default to "3" to anchor to the PoC body. */
    char digits[16];
    size_t dn = 0;
    size_t i = 0;
    for (; i < size && dn < sizeof(digits) - 1; i++) {
        unsigned char c = data[i];
        if (c >= '0' && c <= '9') {
            digits[dn++] = (char)c;
        } else {
            break;
        }
    }
    if (dn == 0) {
        digits[dn++] = '3';
    }
    digits[dn] = '\0';

    /* The fuzz bytes after the consumed digits become free-form header
     * material placed between the first line and the final L: header. */
    const uint8_t *mid = data + i;
    size_t midlen = (i < size) ? (size - i) : 0;

    /* total = fline + mid + tail + digits + '\r'  (no trailing '\n', no NUL) */
    size_t total = flen + midlen + tlen + dn + 1;

    char *buf = (char *)malloc(total);
    if (!buf) {
        return 0;
    }

    size_t off = 0;
    memcpy(buf + off, fline, flen); off += flen;
    if (midlen) { memcpy(buf + off, mid, midlen); off += midlen; }
    memcpy(buf + off, tail, tlen); off += tlen;
    memcpy(buf + off, digits, dn); off += dn;
    buf[off++] = '\r';   /* bare CR as the final byte: the H1 variant */
    /* off == total, buffer intentionally NOT NUL-terminated */

    /* Minimal receive_info_t so receive_msg has a valid source/dst to work
     * with; receive_msg copies the buffer path through parse_msg itself. */
    receive_info_t ri;
    memset(&ri, 0, sizeof(ri));
    ri.src_ip.af = AF_INET;
    ri.src_ip.len = 4;
    ri.src_ip.u.addr32[0] = 0x0100007f; /* 127.0.0.1 */
    ri.dst_ip.af = AF_INET;
    ri.dst_ip.len = 4;
    ri.dst_ip.u.addr32[0] = 0x0100007f;
    ri.src_port = 5060;
    ri.dst_port = 5060;
    ri.proto = PROTO_UDP;

    /* Public entry point into the region: receive_msg -> parse_msg ->
     * parse_headers -> get_hdr_field -> parse_content_length over the
     * unterminated buffer. */
    receive_msg(buf, (unsigned int)total, &ri);

    free(buf);
    return 0;
}