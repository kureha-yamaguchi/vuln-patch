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

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ------------------------------------------------------------------
     * Route 1: drive the SAME bytes directly into parse_content_length
     * via a freshly-built "Content-Length:" header message, exercising
     * the touched EOH / end-of-buffer logic on an input that the normal
     * parse_msg first-line/hname preamble would otherwise reshape.
     *
     * Keep the PoC byte-to-API mapping: the PoC payload is appended as a
     * Content-Length header value so the exact bytes still reach
     * parse_content_length through get_hdr_field.
     * ---------------------------------------------------------------- */
    {
        /* Build: "MESSAGE sip:a SIP/2.0\r\nL:" + <data> so that the
         * compact Content-Length header ("L") body is exactly <data>. */
        static const char pre[] = "MESSAGE sip:a SIP/2.0\r\nL:";
        size_t prelen = sizeof(pre) - 1;
        char *buf = (char*)malloc(prelen + size);
        if (buf) {
            memcpy(buf, pre, prelen);
            if (size) memcpy(buf + prelen, data, size);

            sip_msg_t m;
            memset(&m, 0, sizeof(m));
            m.buf = buf;
            m.len = (unsigned int)(prelen + size);

            if (parse_msg(m.buf, m.len, &m) >= 0) {
                /* exercise further parsing paths on the built message */
                parse_headers(&m, HDR_EOH_F, 0);
            }
            free_sip_msg(&m);
            free(buf);
        }
    }

    /* ------------------------------------------------------------------
     * Route 2: call parse_content_length DIRECTLY on the raw PoC bytes.
     * This is a distinct entry path into the touched region that does not
     * go through parse_hname/eat_lws_end preamble stripping, so the
     * leading/trailing whitespace + EOH handling (the lines the fix
     * changed) is exercised on buffer boundaries the main parser never
     * produces.  Add an oracle: a successful parse must return a pointer
     * inside [buffer, end].
     * ---------------------------------------------------------------- */
    {
        char *b = (char*)malloc(size ? size : 1);
        if (b) {
            if (size) memcpy(b, data, size);
            char *end = b + size;
            int length = -12345;
            char *r = parse_content_length(b, end, &length);
            if (r != 0) {
                /* oracle: returned cursor must stay within the buffer */
                if (r < b || r > end) {
                    fprintf(stderr,
                        "[oracle:clen-cursor] parse_content_length returned "
                        "out-of-range pointer %p not in [%p,%p]\n",
                        (void*)r, (void*)b, (void*)end);
                    abort();
                }
                /* oracle: a parsed length must be non-negative (the
                 * function only accepts digit runs) */
                if (length < 0) {
                    fprintf(stderr,
                        "[oracle:clen-neg] parse_content_length produced "
                        "negative length %d on accepted input\n", length);
                    abort();
                }
            }
            free(b);
        }
    }

    /* ------------------------------------------------------------------
     * Route 3: feed a slice (empty / single-byte boundary) to stress the
     * new buffer>=end guard and the p+1 lookahead reads around EOH.
     * ---------------------------------------------------------------- */
    {
        size_t n = size > 2 ? 2 : size;   /* tiny boundary buffer */
        char *b = (char*)malloc(n ? n : 1);
        if (b) {
            if (n) memcpy(b, data, n);
            int length = 0;
            (void)parse_content_length(b, b + n, &length);
            /* also exercise the exact empty-buffer edge (buffer==end) */
            (void)parse_content_length(b, b, &length);
            free(b);
        }
    }

    return 0;
}