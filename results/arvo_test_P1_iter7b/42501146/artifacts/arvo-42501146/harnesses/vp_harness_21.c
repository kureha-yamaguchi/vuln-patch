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
 * Route: drive the raw, non-NUL-terminated buffer into the header loop via a
 * RE-ENTRANT parse (next=1), then re-request HDR_CONTENTLENGTH_F.  This exercises
 * parse_headers' next=1 branch (sibling hypothesis H6) which no accepted harness
 * in this set has walked, and reaches parse_content_length over the same
 * unterminated buffer on a *second* pass.  Plus an oracle: content_length->parsed,
 * when a Content-Length header was successfully parsed, must be non-negative and
 * its body must lie strictly inside [buf, buf+len).  Any correct parser preserves
 * this; a fix that merely suppresses the under-read symptom but leaves the
 * body-pointer arithmetic wrong is caught here.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Copy WITHOUT NUL padding so the terminator-past-end assumption is tested.
     * We hand the library a buffer whose last valid byte is buf[size-1]. */
    char *buf = (char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* First pass: generic header walk requesting EOH (drives the full loop). */
    parse_headers(&msg, HDR_EOH_F, 0);

    /* NEW ROUTE: re-entrant parse (next=1) clearing then re-requesting the
     * content-length flag, re-walking from msg->unparsed over the raw buffer. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

    /* Second re-entrant pass with a different flag to exercise the next=1
     * re-walk for a numeric sibling helper (retry-after / cseq scanners). */
    parse_headers(&msg, HDR_CSEQ_F, 1);

    /* ORACLE: validate parsed Content-Length consistency. */
    if (msg.content_length) {
        struct hdr_field *clh = msg.content_length;
        long clv = (long)clh->parsed;
        char *bstart = clh->body.s;
        char *bend = bstart + clh->body.len;
        char *mstart = msg.buf;
        char *mend = msg.buf + msg.len;

        if (clh->body.len > 0 &&
            (bstart < mstart || bend > mend)) {
            fprintf(stderr,
                "[oracle:clen-body-oob] content-length body [%p,%p) escapes msg [%p,%p)\n",
                (void *)bstart, (void *)bend, (void *)mstart, (void *)mend);
            abort();
        }
        if (clv < 0) {
            fprintf(stderr,
                "[oracle:clen-negative] parsed content-length value %ld < 0\n", clv);
            abort();
        }
    }

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}