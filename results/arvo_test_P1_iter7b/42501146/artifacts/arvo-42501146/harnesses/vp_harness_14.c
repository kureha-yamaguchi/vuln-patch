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

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- ANCHOR: feed PoC bytes to parse_msg exactly as the reference
     * harness does (same raw (data,size), no prefix, no re-encode) ---- */
    sip_msg_t orig_inv = { };
    orig_inv.buf = (char*)data;
    orig_inv.len = size;

    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto explore;
    }

    /* Request full header walk over the untrusted, non-NUL-terminated
     * buffer: drives get_hdr_field -> parse_content_length for a final,
     * unterminated Content-Length header (same site the PoC hits). */
    parse_headers(&orig_inv, HDR_EOH_F, 0);

    /* H6-flavoured re-entry: a second pass with next=1 re-walks the same
     * final header from msg->unparsed. A fix that only hardens the first
     * pass (or relied on prior NUL padding) can still under-read here. */
    parse_headers(&orig_inv, HDR_CONTENTLENGTH_F, 1);

    free_sip_msg(&orig_inv);

explore:
    /* ---- NEW ROUTE: call get_hdr_field DIRECTLY on a harness-built
     * Content-Length header whose body is terminated by a BARE CR at the
     * very end of the heap allocation (H1 variant). This reaches
     * parse_content_length's header-terminator check
     *   (*(p++)!='\n') && (*(p-1)!='\r' || *(p++)!='\n')
     * where, after a trailing '\r' that is the last byte, *(p++) reads
     * end[0] with NO bound check -- a different statement than the PoC's
     * LM_ERR *p deref, so a fix limited to the error path misses it.
     *
     * get_hdr_field is not called directly by any accepted harness. ---- */
    {
        /* Carve a short numeric body from the fuzz bytes; let the fuzzer
         * own every byte so it can vary the digits / whitespace / the
         * final terminator freely. */
        size_t bodymax = size;
        if (bodymax > 32) bodymax = 32;

        /* Build "L:" + <carved body> + '\r'  (NO trailing '\n'),
         * placed so the '\r' is the final heap byte -> ASAN red zone
         * directly past it. */
        size_t hlen = 2 /* "L:" */ + bodymax + 1 /* '\r' */;
        char *hbuf = (char*)malloc(hlen);
        if (!hbuf) goto done;

        hbuf[0] = 'L';
        hbuf[1] = ':';
        for (size_t i = 0; i < bodymax; i++) {
            char c = (char)data[i];
            /* keep it inside a plausible CL body: digits / space / tab,
             * but do NOT clamp the controlling tail -- the fuzzer picks. */
            hbuf[2 + i] = c;
        }
        /* Force the very last byte to be a bare CR with no following LF,
         * so the buffer ends mid-terminator-check. */
        hbuf[hlen - 1] = '\r';

        struct hdr_field hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.type = HDR_ERROR_T;

        /* end == hbuf+hlen: exactly one past the last ('\r') byte.
         * No padding, no NUL -> any read of end[0] is OOB. */
        char *r = get_hdr_field(hbuf, hbuf + hlen, &hdr);

        /* Oracle: if get_hdr_field reports success on a Content-Length
         * header whose body never contained a proper CRLF terminator,
         * that is a parse that accepted an unterminated header -- flag it
         * only when the library claims success (r!=0) yet the final two
         * bytes are not "\r\n". A correct implementation must not accept
         * a Content-Length header that lacks its terminating LF. */
        if (r != 0 && hdr.type == HDR_CONTENTLENGTH_T) {
            /* buffer ends in bare '\r', no '\n' can follow within bounds */
            fprintf(stderr,
                "[oracle:h1-cl-bare-cr] parse_content_length accepted an "
                "unterminated Content-Length body (no LF before end)\n");
            /* free parsed body if any owned by hdr (int stored inline) */
            clean_hdr_field(&hdr);
            free(hbuf);
            abort();
        }

        clean_hdr_field(&hdr);
        free(hbuf);
    }

done:
    return 0;
}