#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../../core/parser/msg_parser.h"
#include "../../core/parser/hf.h"
#include "../../core/parser/parse_hname2.h"
#include "../../core/str.h"
#include "../../core/id.h"

/* get_to_uid(str* uid, struct sip_msg* msg) lives in src/core/id.c,
 * is compiled into libkamilio.a, and internally calls
 * parse_headers(msg, HDR_TO_F|..., 0) -> get_hdr_field ->
 * (for a Content-Length final header) parse_content_length,
 * over the same non-NUL-terminated buffer.  It is a public core
 * entry point that no accepted harness calls. */
extern int get_to_uid(str* uid, struct sip_msg* msg);

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!inited) {
        ksr_hname_init_index();
        inited = 1;
    }
    if (size < 1)
        return 0;

    /* The reference harness maps (data,size) straight into msg->buf/len
     * with no re-encoding; keep that mapping so the recorded PoC stays a
     * valid seed. */
    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = (char *)data;
    msg.len = (unsigned int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE: drive the parsed message into get_to_uid(), a core
     * public entry point that re-walks the header loop (parse_headers ->
     * get_hdr_field) on the same unterminated buffer, reaching
     * parse_content_length for a trailing Content-Length header through
     * a path no accepted harness exercises. */
    {
        str uid;
        memset(&uid, 0, sizeof(uid));
        (void)get_to_uid(&uid, &msg);
    }

    /* Also request HDR_EOH_F to force a full header walk (second pass
     * over the final, unterminated header via parse_headers next=0). */
    parse_headers(&msg, HDR_EOH_F, 0);

cleanup:
    free_sip_msg(&msg);
    return 0;
}