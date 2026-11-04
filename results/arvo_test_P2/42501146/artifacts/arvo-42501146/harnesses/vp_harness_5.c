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

#include "../../core/parser/parse_content.h"
#include "../../core/parser/parse_retry_after.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/*
 * Route rationale:
 *  - Primary parse goes through parse_msg -> parse_headers, same anchor as the
 *    reference harness so the recorded PoC remains a valid seed.
 *  - NEW ROUTE 1: we re-enter parse_headers with the `next` re-entrancy flag
 *    set (=1) and a Content-Length-specific flag mask, exercising the
 *    orig_flag / parsed_flag masking path that the generic harness never drives.
 *  - NEW ROUTE 2: we call parse_retry_after() directly on the fuzzed buffer.
 *    This is an uncovered sibling parser reached from get_hdr_field's
 *    HDR_RETRY_AFTER_T branch, and it shares the exact same "walk to end
 *    looking for EOL" root-cause pattern that the parse_content_length fix
 *    hardened. Driving the raw bytes through it probes whether the sibling
 *    parser has the same unbounded-read flaw the fix addressed in
 *    parse_content_length.
 *  - METAMORPHIC ORACLE: parse_content_length must never return a pointer
 *    outside [buffer, end]. We call it directly over progressively shrinking
 *    sub-buffers of the fuzzed input and assert the returned cursor stays
 *    within bounds. A correct implementation always satisfies this; a fix
 *    that merely suppressed the reported symptom but left a boundary slip
 *    would be caught here.
 */

static void oracle_content_length(char *buf, char *end)
{
    if (buf >= end)
        return;
    int len = 0;
    char *res = parse_content_length(buf, end, &len);
    if (res != 0) {
        if (res < buf || res > end) {
            fprintf(stderr,
                "[oracle:pcl-bounds] parse_content_length returned out-of-range "
                "cursor: res=%p buf=%p end=%p\n",
                (void*)res, (void*)buf, (void*)end);
            abort();
        }
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference mapping: raw bytes are the SIP message buffer. */
    sip_msg_t orig = { };
    orig.buf = (char*)data;
    orig.len = size;

    if (parse_msg(orig.buf, orig.len, &orig) < 0) {
        goto direct_probes;
    }

    /* NEW ROUTE 1: re-entrant parse_headers with next=1 and a different
     * flag mask than any accepted harness (they use HDR_TO_F / 0). This
     * drives the orig_flag save/restore and parsed_flag masking logic. */
    parse_headers(&orig, HDR_CONTENTLENGTH_F, 1);
    parse_headers(&orig, HDR_EOH_F, 1);

direct_probes:
    {
        /*
         * Build a NUL-terminated working copy so direct parser calls over
         * sub-ranges never run off a non-terminated region of `data`.
         */
        char *work = (char*)malloc(size + 1);
        if (work) {
            memcpy(work, data, size);
            work[size] = '\0';
            char *wbeg = work;
            char *wend = work + size;

            /* NEW ROUTE 2: uncovered sibling parser, same root-cause family. */
            unsigned after = 0;
            int err = 0;
            parse_retry_after(wbeg, wend, &after, &err);

            /* METAMORPHIC / bounds oracle over the whole and a shifted range. */
            oracle_content_length(wbeg, wend);
            if (size > 1) {
                oracle_content_length(wbeg + 1, wend);
                oracle_content_length(wbeg, wend - 1);
            }

            free(work);
        }
    }

    free_sip_msg(&orig);
    return 0;
}