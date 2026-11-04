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
#include "../parser/parse_content.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/*
 * H4 route: build a multipart/mixed SIP INVITE in-harness and drive it into
 * parse_sdp -> parse_mixed_content -> find_sdp_line_delimiter, the same root
 * cause as the recorded crash, but reached through the sdpops-style dialect:
 * we carve the boundary delimiter AND the body bytes from the fuzz input so the
 * terminal '--<boundary>' can land flush against the end of the buffer.
 *
 * New-route work (not done by the reference harness): we explicitly parse the
 * Content-Type header and extract the multipart delimiter via
 * parse_content_type_hdr + get_mixed_part_delimiter BEFORE the anchored
 * parse_sdp call, mirroring what sdp_keep_codecs_by_name feeds the parser.
 */

static const char hdr_prefix[] =
    "INVITE sip:b@h SIP/2.0\r\n"
    "Via: SIP/2.0/UDP h\r\n"
    "From: <sip:a@h>;tag=1\r\n"
    "To: <sip:b@h>\r\n"
    "Call-ID: c@h\r\n"
    "CSeq: 1 INVITE\r\n"
    "Content-Type: multipart/mixed;boundary=";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Carve: first byte selects boundary length (1..16), fuzzer owns it. */
    size_t blen = (size_t)(data[0] % 16) + 1;
    const uint8_t *bsrc = data + 1;
    size_t avail = size - 1;
    if (blen > avail)
        blen = avail;

    const uint8_t *body = bsrc + blen;
    size_t body_len = avail - blen;

    /* Build boundary token from fuzz bytes, forcing printable-ish chars that
     * survive header parsing but keep the length under fuzzer control. */
    char boundary[17];
    for (size_t i = 0; i < blen; i++) {
        unsigned char c = bsrc[i];
        if (c < 33 || c > 126 || c == ';' || c == ',' || c == '"' ||
            c == '=' || c == ' ')
            c = 'x';
        boundary[i] = (char)c;
    }
    boundary[blen] = '\0';

    /*
     * Assemble the full message:
     *   <headers>Content-Type: multipart/mixed;boundary=<B>\r\n
     *   \r\n                                  (end of headers)
     *   <fuzz body bytes>                     (may end in "--<B>")
     *
     * Append a canonical "--<B>" terminal boundary so even when the fuzzer's
     * body does not end in '--', the terminal-delimiter case is reachable;
     * mutation can still drive the body to end in '--' on its own.
     */
    size_t hdr_len = sizeof(hdr_prefix) - 1;
    size_t cap = hdr_len + blen + 4 /*\r\n\r\n*/ + body_len + 2 + blen + 8;
    char *buf = (char *)malloc(cap + 1);
    if (!buf)
        return 0;

    size_t off = 0;
    memcpy(buf + off, hdr_prefix, hdr_len);  off += hdr_len;
    memcpy(buf + off, boundary, blen);       off += blen;
    buf[off++] = '\r'; buf[off++] = '\n';    /* end Content-Type */
    buf[off++] = '\r'; buf[off++] = '\n';    /* end of headers   */

    /* splice the raw fuzz body (owned by fuzzer, not re-encoded) */
    if (body_len) {
        memcpy(buf + off, body, body_len);
        off += body_len;
    }
    /* terminal boundary deliberately flush at end-of-buffer: "--<B>" */
    buf[off++] = '-'; buf[off++] = '-';
    memcpy(buf + off, boundary, blen); off += blen;

    /* NOTE: no trailing CRLF/NUL after the terminal boundary on purpose; the
     * message length ends here so find_sdp_line_delimiter's strncmp(cp1+2,...)
     * can read past plimit when delimiter.len bytes don't fit. */

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = off;

    if (parse_msg(buf, off, &msg) < 0) {
        goto cleanup;
    }

    /* New-route work before the anchor: derive the delimiter the same way the
     * sdpops path implicitly does, exercising parse_content_type_hdr and
     * get_mixed_part_delimiter on the attacker-controlled Content-Type. */
    int mime = parse_content_type_hdr(&msg);
    if (mime > 0 && msg.content_type) {
        str mp_delim;
        memset(&mp_delim, 0, sizeof(mp_delim));
        get_mixed_part_delimiter(&(msg.content_type->body), &mp_delim);
    }

    /* Anchor: same root cause, reached via a multipart body whose terminal
     * '--<boundary>' sits flush at end of buffer. */
    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}