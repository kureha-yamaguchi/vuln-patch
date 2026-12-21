#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

extern char *find_sdp_line_delimiter(char *p, char *plimit, str delimiter);
extern char *find_next_sdp_line_delimiter(
        char *p, char *plimit, str delimiter, char *defptr);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t orig_inv = { };
    str delimiter;
    str body;
    char *body_end;
    char *first;
    int mime;

    orig_inv.buf = (char *)data;
    orig_inv.len = size;
    if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0)
        goto cleanup;

    /* Preserve the reference target's route for the unmodified PoC. */
    parse_sdp(&orig_inv);

    /* Probe the delimiter scanner directly using the parsed message's
     * actual body and boundary, including when SDP parsing rejected them. */
    mime = parse_content_type_hdr(&orig_inv);
    if (mime > 0
            && ((unsigned int)mime >> 16) == TYPE_MULTIPART
            && (mime & 0x00ff) == SUBTYPE_MIXED
            && orig_inv.content_type != NULL
            && get_mixed_part_delimiter(
                    &orig_inv.content_type->body, &delimiter) > 0) {
        body.s = get_body(&orig_inv);
        if (body.s != NULL) {
            body.len = orig_inv.len - (int)(body.s - orig_inv.buf);
            if (body.len > 0 && delimiter.s != NULL && delimiter.len > 0) {
                body_end = body.s + body.len;
                first = find_sdp_line_delimiter(
                        body.s, body_end, delimiter);
                if (first != NULL)
                    find_next_sdp_line_delimiter(
                            first, body_end, delimiter, body_end);

                if (body.len > 1)
                    find_sdp_line_delimiter(
                            body.s + 1, body_end, delimiter);
            }
        }
    }

cleanup:
    free_sip_msg(&orig_inv);
    return 0;
}