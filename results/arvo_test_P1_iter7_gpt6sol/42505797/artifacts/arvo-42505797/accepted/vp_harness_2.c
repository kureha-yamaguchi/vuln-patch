#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = { };
    str delimiter;
    char *body;
    char *limit;

    msg.buf = (char *)data;
    msg.len = size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Preserve the reference harness's route for the recorded PoC. */
    parse_sdp(&msg);

    /* Exercise the delimiter search directly as well as through parse_sdp. */
    if (msg.content_type == NULL
            || get_mixed_part_delimiter(&msg.content_type->body,
                                        &delimiter) <= 0
            || delimiter.len < 0)
        goto cleanup;

    body = get_body(&msg);
    limit = msg.buf + msg.len;
    if (body == NULL || body < msg.buf || body > limit)
        goto cleanup;

    find_sdp_line_delimiter(body, limit, delimiter);

    if ((size_t)(limit - body) >= (size_t)delimiter.len + 2)
        find_next_sdp_line_delimiter(body, limit, delimiter, limit);

cleanup:
    free_sip_msg(&msg);
    return 0;
}