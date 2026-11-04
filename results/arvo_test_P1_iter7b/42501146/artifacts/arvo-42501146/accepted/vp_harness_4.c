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

/* public, linkable entry point into the same region:
 *   sr_hdr_add -> parse_headers(HDR_EOH_F) -> get_hdr_field -> parse_content_length
 * declared in src/core/data_lump.h */
extern int sr_hdr_add(sip_msg_t *msg, str *sname, str *sbody);

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        ksr_hname_init_index();
        g_init = 1;
    }

    if (size == 0)
        return 0;

    /* Keep the reference harness bytes-to-API mapping: pass (data,size)
     * straight into parse_msg as the raw, non-NUL-terminated buffer so the
     * recorded PoC stays a valid seed. */
    sip_msg_t msg = { };
    msg.buf = (char*)data;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* New route: drive the already-parsed message through sr_hdr_add, which
     * requests a full-header parse (HDR_EOH_F) over the same untrusted,
     * unterminated buffer, re-walking any trailing Content-Length header
     * through get_hdr_field -> parse_content_length. This is a public caller
     * no accepted harness exercises. */
    str sname;
    str sbody;
    sname.s = "X-Fuzz";
    sname.len = 6;
    sbody.s = "1";
    sbody.len = 1;

    sr_hdr_add(&msg, &sname, &sbody);

cleanup:
    free_sip_msg(&msg);
    return 0;
}