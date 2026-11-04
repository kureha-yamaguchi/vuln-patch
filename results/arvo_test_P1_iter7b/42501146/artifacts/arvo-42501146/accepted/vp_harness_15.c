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

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Keep the reference harness's byte-to-API mapping EXACTLY:
     * the raw (data,size) become the message buffer with no re-encoding,
     * so the recorded PoC still drives parse_msg -> parse_headers ->
     * get_hdr_field -> parse_content_length over an unpadded buffer. */
    if (size == 0) {
        return 0;
    }

    sip_msg_t orig_inv;
    memset(&orig_inv, 0, sizeof(orig_inv));
    orig_inv.buf = (char*)data;
    orig_inv.len = (unsigned int)size;

    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE: sr_kemi_hdr_remove is a public KEMI entry point that no
     * accepted harness calls. Internally it issues parse_headers(HDR_EOH_F,0)
     * on msg->buf, re-walking the full header loop (and thus
     * get_hdr_field -> parse_content_length for a trailing, unterminated
     * Content-Length header) over the same non-NUL-padded buffer, through a
     * code path the existing set does not exercise. We drive the fuzz bytes
     * through this route before any other region call. */
    {
        /* Carve a header-name to remove from the first fuzz bytes; give the
         * fuzzer the whole range of names (do not clamp to a safe value), so
         * it can also request Content-Length / "L" removal which forces the
         * full EOH parse over the unterminated tail. */
        static char nbuf[64];
        size_t nlen = size;
        if (nlen > sizeof(nbuf)) {
            nlen = sizeof(nbuf);
        }
        /* strip any CR/LF so the header-name string itself is clean and the
         * removal is driven purely by the (already fully parsed) msg->buf. */
        size_t j = 0;
        for (size_t i = 0; i < nlen && j < sizeof(nbuf); i++) {
            char c = (char)data[i];
            if (c == '\r' || c == '\n' || c == ':' || c == ' ' || c == '\t') {
                continue;
            }
            nbuf[j++] = c;
        }
        if (j == 0) {
            /* fall back to the compact Content-Length name so we always drive
             * the EOH walk, which is the whole point of this route. */
            nbuf[0] = 'L';
            j = 1;
        }
        str hname;
        hname.s = nbuf;
        hname.len = (int)j;

        /* This calls parse_headers(HDR_EOH_F,0) internally -> full header
         * loop -> parse_content_length on the unpadded buffer. */
        sr_kemi_hdr_remove(&orig_inv, &hname);
    }

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}