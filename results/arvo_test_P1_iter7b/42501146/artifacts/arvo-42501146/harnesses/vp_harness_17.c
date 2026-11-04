#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../../core/parser/msg_parser.h"
#include "../../core/parser/hf.h"
#include "../../core/data_lump.h"
#include "../../core/str.h"
#include "../../core/parser/parse_hname2.h"

/* core-linked public entry points that re-walk the message headers,
 * reaching get_hdr_field -> parse_content_length on the raw (unpadded)
 * msg->buf via a route the reference harness does not take. */
int sr_hdr_add(sip_msg_t *msg, str *sname, str *sbody);

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        ksr_hname_init_index();
        g_init = 1;
    }

    if (size < 1)
        return 0;

    /* Carve a flag byte that steers which header the message is driven
     * through, then treat the rest as the raw SIP message (same
     * bytes-to-API mapping as the reference harness: pass the buffer
     * straight to parse_msg with no re-encoding). */
    uint8_t mode = data[0];
    const uint8_t *msgdata = data + 1;
    size_t msglen = size - 1;

    if (msglen < 1)
        return 0;

    /* parse_msg mutates the buffer in place; copy without NUL padding so
     * the buffer ends exactly at msg->len (reproducing the unpadded
     * condition that lets parse_content_length under-read). */
    char *buf = (char *)malloc(msglen);
    if (!buf)
        return 0;
    memcpy(buf, msgdata, msglen);

    sip_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = (unsigned int)msglen;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* Route 1: drive the header loop again through sr_hdr_add, which
     * calls parse_headers(HDR_EOH_F) on the live msg before inserting a
     * lump. This re-walks the final, possibly-unterminated header
     * (e.g. a trailing "L:3 " Content-Length body) from a new core
     * entry point. */
    {
        static char sn[] = "X-Test";
        static char sb[] = "y";
        str sname = { sn, (int)(sizeof(sn) - 1) };
        str sbody = { sb, (int)(sizeof(sb) - 1) };
        sr_hdr_add(&msg, &sname, &sbody);
    }

    /* Route 2: explicitly request Content-Length parsing, reaching
     * parse_content_length over the same raw buffer. mode low bit
     * decides whether we also force a re-entrant parse pass. */
    parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

    if (mode & 0x01) {
        /* re-entrant parse (next=1): re-walk the same final header. */
        parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);
    }

    if (mode & 0x02) {
        parse_headers(&msg, HDR_EOH_F, 0);
    }

cleanup:
    free_sip_msg(&msg);
    free(buf);
    return 0;
}