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

/* public prototype from src/core/parser/parse_content.h */
char* parse_content_length(char* const buffer, const char* const end,
		int* const length);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/* New route: walk the header block by hand with get_hdr_field() on an
 * exact-size heap copy (no NUL terminator, no slack), so any read at or
 * past 'end' by a per-header body parser is reported. */
static void walk_headers_direct(char *buf, size_t len)
{
    char *end = buf + len;
    char *tmp = buf;
    struct msg_start fl;
    int iter = 0;

    while (tmp < end && (*tmp == '\n' || *tmp == '\r' || *tmp == '\0'
                || *tmp == '\t' || *tmp == ' '))
        tmp++;
    if (tmp >= end)
        return;

    memset(&fl, 0, sizeof(fl));
    tmp = parse_first_line(tmp, (unsigned int)(end - tmp), &fl);
    if (fl.type != SIP_REQUEST && fl.type != SIP_REPLY)
        return;
    if (tmp == NULL || tmp < buf || tmp > end)
        return;

    while (tmp < end && iter++ < 256) {
        struct hdr_field hf;
        char *rest;
        memset(&hf, 0, sizeof(hf));
        hf.type = HDR_ERROR_T;
        rest = get_hdr_field(tmp, end, &hf);
        if (hf.type == HDR_ERROR_T || hf.type == HDR_EOH_T) {
            clean_hdr_field(&hf);
            break;
        }
        if (hf.type == HDR_CONTENTLENGTH_T) {
            /* oracle: body must lie inside the buffer */
            if (hf.body.s < buf || hf.body.s + hf.body.len > end) {
                fprintf(stderr, "[oracle:clen-body-range] content-length body "
                        "escapes buffer\n");
                abort();
            }
        }
        clean_hdr_field(&hf);
        if (rest == NULL || rest <= tmp || rest > end)
            break;
        tmp = rest;
    }
}

/* Direct route: hand parse_content_length the bytes after every ':' in an
 * exact-size buffer, i.e. bodies whose tail runs right up to 'end'. */
static void direct_clen(char *buf, size_t len)
{
    char *end = buf + len;
    char *p = buf;
    int n = 0;
    while (p < end && n++ < 32) {
        char *c = memchr(p, ':', (size_t)(end - p));
        int val = -1;
        char *r;
        if (!c || c + 1 >= end)
            break;
        r = parse_content_length(c + 1, end, &val);
        if (r != NULL) {
            if (r < c + 1 || r > end) {
                fprintf(stderr, "[oracle:clen-ret-range] parse_content_length "
                        "returned pointer outside [buffer,end]\n");
                abort();
            }
            if (val < 0 && val != -1) {
                /* overflowed number: not a memory bug, ignore */
            }
        }
        p = c + 1;
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t orig_inv = { };
    char *copy;

    if (size == 0)
        return 0;

    /* new routes first, on an exact-size copy */
    copy = (char *)malloc(size);
    if (copy) {
        memcpy(copy, data, size);
        walk_headers_direct(copy, size);
        memcpy(copy, data, size);
        direct_clen(copy, size);
        free(copy);
    }

    /* anchor: same byte mapping as the reference harness */
    orig_inv.buf = (char*)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
        goto cleanup;
    }

    /* drive the remaining headers (including Content-Length) */
    parse_headers(&orig_inv, HDR_EOH_F, 0);

    if (orig_inv.content_length) {
        struct hdr_field *cl = orig_inv.content_length;
        if (cl->body.s && (cl->body.s < orig_inv.buf ||
                    cl->body.s + cl->body.len > orig_inv.buf + orig_inv.len)) {
            fprintf(stderr, "[oracle:msg-clen-range] msg content_length body "
                    "outside message buffer\n");
            abort();
        }
    }

    parse_sdp(&orig_inv);
    parse_to_header(&orig_inv);
    parse_contact_header(&orig_inv);

cleanup:
    free_sip_msg(&orig_inv);

    return 0;
}