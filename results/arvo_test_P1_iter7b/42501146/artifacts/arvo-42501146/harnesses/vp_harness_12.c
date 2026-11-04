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
 * H1: parse_content_length, bare-CR terminator variant.
 *
 * Root cause: after a '\r' that is the last byte of the buffer,
 * parse_content_length does  (*(p++)!='\n') && (*(p-1)!='\r' || *(p++)!='\n')
 * -- the second *(p++) reads end[0] without a bound check.  Fuzz buffers are
 * not NUL-padded, so a Content-Length body ending in a lone '\r' reads one
 * byte past the heap allocation.
 *
 * Container built here (no Via header -> the first parse_headers(HDR_VIA_F,0)
 * inside parse_msg walks every header to EOH, reaching the trailing
 * Content-Length body).  The Content-Length body tail is carved from fuzz
 * bytes so the fuzzer owns whether the final byte is a bare '\r'.
 *
 * New route vs. the accepted set:
 *   - a re-entrant parse_headers(msg, HDR_CONTENTLENGTH_F, next=1) pass,
 *     re-walking the final unterminated header from msg->unparsed;
 *   - an explicit HDR_EOH_F full-header drive.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least a few bytes to form a Content-Length body tail. */
    if (size < 1 || size > 4096)
        return 0;

    /* Carve: first byte selects compact ("l:"/"L:") vs long header name,
     * giving the fuzzer two ways into the HDR_CONTENTLENGTH_T switch arm. */
    int compact = (data[0] & 1);
    const uint8_t *body = data;        /* remainder == Content-Length body */
    size_t bodylen = size;

    /* Fixed, minimal, Via-less first line so parse_first_line yields a
     * SIP_REQUEST and parse_headers walks straight to our final header. */
    static const char line[] = "OPTIONS sip:a SIP/2.0\r\n";
    const char *hname = compact ? "l:" : "Content-Length:";
    size_t hnlen = strlen(hname);
    size_t llen = sizeof(line) - 1;

    /* Assemble: <first line><hdr-name><fuzzed body>, with NO final CRLF and
     * NO NUL terminator -- the buffer ends exactly where the fuzzer left it,
     * so a trailing '\r' in the body sits at end-1. */
    size_t total = llen + hnlen + bodylen;
    char *buf = (char *)malloc(total);   /* intentionally not NUL-padded */
    if (!buf)
        return 0;
    memcpy(buf, line, llen);
    memcpy(buf + llen, hname, hnlen);
    memcpy(buf + llen + hnlen, body, bodylen);

    sip_msg_t msg = { 0 };
    msg.buf = buf;
    msg.len = (unsigned int)total;

    /* Anchor: same bytes-to-API mapping as the reference harness.  The
     * trailing Content-Length header (last field, no CRLF) is scanned by
     * parse_content_length over a non-NUL-terminated buffer. */
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Explore 1: explicit full-header drive. */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* Explore 2: re-entrant pass -- re-walk the same final, unterminated
     * Content-Length header from msg->unparsed with next=1.  This is a call
     * order no accepted harness uses and exercises the second-pass path. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}