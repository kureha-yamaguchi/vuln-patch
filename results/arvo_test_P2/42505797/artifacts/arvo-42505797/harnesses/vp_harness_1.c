#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/*
 * First harness: most direct route into find_sdp_line_delimiter.
 *
 * The PoC is a multipart/mixed SIP message whose body contains "--"
 * boundary markers near the end of the buffer. parse_sdp() detects
 * TYPE_MULTIPART/SUBTYPE_MIXED, extracts the boundary delimiter via
 * get_mixed_part_delimiter(), then calls parse_mixed_content() which
 * walks the body with find_sdp_line_delimiter() -> ser_memmem() ->
 * strncmp(). The fix only hardened ONE of the two bounds checks around
 * the strncmp; this harness keeps the exact bytes->API mapping of the
 * reference target so the recorded PoC remains a valid seed, and then
 * re-drives the parsed message to vary re-entrant state around the
 * delimiter scan.
 *
 * We keep the reference harness mapping (data -> raw SIP message buffer,
 * no length prefix, no re-encoding) so the PoC is anchored. We then
 * diverge: parse_sdp is invoked a second time on a freshly initialized
 * copy to exercise the "already parsed" / re-entrant path, and we also
 * walk the body ourselves via get_body so later harnesses can take
 * other routes while this one keeps the most direct one.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: identical bytes->API mapping as the reference target. */
    sip_msg_t orig_inv = { };
    orig_inv.buf = (char*)data;
    orig_inv.len = size;

    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    /* Primary route: straight into the touched region. */
    parse_sdp(&orig_inv);

    /* Explore: re-enter parse_sdp (exercises the "already parsed"
     * short-circuit and any state left dangling around the body). */
    parse_sdp(&orig_inv);

    /* Explore: independently resolve the body pointer the same way
     * parse_sdp does, so mutations that break content-type parsing
     * still drive get_body / body-length arithmetic. */
    {
        str body;
        body.s = get_body(&orig_inv);
        if (body.s != NULL) {
            body.len = orig_inv.len - (int)(body.s - orig_inv.buf);
            if (body.len > 0) {
                /* Re-run content-type detection; this is what selects
                 * the multipart delimiter path in parse_sdp. */
                parse_content_type_hdr(&orig_inv);
            }
        }
    }

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}