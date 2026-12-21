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
    struct hdr_field mime_hdr = { };
    char *end;

    /* Preserve the reference target's mapping of the PoC into parse_msg. */
    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /*
     * Exercise the SDP multipart header parser on the actual Content-Type
     * header before parse_sdp searches the body for its boundary.
     */
    if (parse_content_type_hdr(&msg) > 0 && msg.content_type != NULL) {
        end = msg.buf + msg.len;
        if (msg.content_type->name.s >= msg.buf &&
            msg.content_type->name.s < end) {
            get_sdp_hdr_field(msg.content_type->name.s, end, &mime_hdr);
        }
    }

    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}