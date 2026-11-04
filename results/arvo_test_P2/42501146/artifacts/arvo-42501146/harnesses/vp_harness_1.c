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

/* public prototype from src/core/parser/parse_content.c */
char* parse_content_length(char* const buffer, const char* const end,
		int* const length);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

static void drive_content_length_direct(const uint8_t *data, size_t size)
{
    char *buf;
    char *p;
    char *end;
    int len = 0;
    size_t i;

    if (size == 0)
        return;
    /* exact-size heap copy, no terminator, so any over-read is caught */
    buf = (char*)malloc(size);
    if (!buf)
        return;
    memcpy(buf, data, size);
    end = buf + size;

    /* whole buffer as a Content-Length body */
    (void)parse_content_length(buf, end, &len);

    /* body starting right after the first ':' (like get_hdr_field would) */
    for (i = 0; i < size; i++) {
        if (buf[i] == ':') {
            p = buf + i + 1;
            (void)parse_content_length(p, end, &len);
            /* and the trailing tail after any successful parse */
            if (p < end) {
                char *r = parse_content_length(p, end, &len);
                if (r && r < end)
                    (void)parse_content_length(r, end, &len);
            }
            break;
        }
    }
    free(buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t orig_inv;

    memset(&orig_inv, 0, sizeof(orig_inv));
    orig_inv.buf = (char*)data;
    orig_inv.len = size;

    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) >= 0) {
        /* parse every header up to end-of-headers: reaches
         * get_hdr_field -> parse_content_length for any CL header */
        parse_headers(&orig_inv, HDR_EOH_F, 0);

        /* re-entrant use: request again with next=1 */
        parse_headers(&orig_inv, HDR_EOH_F, 1);

        parse_sdp(&orig_inv);
        parse_to_header(&orig_inv);
        parse_contact_header(&orig_inv);
    }
    free_sip_msg(&orig_inv);

    /* direct route into the patched function on the raw bytes */
    drive_content_length_direct(data, size);

    return 0;
}