#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sip_msg_t msg = {0};
    struct hdr_field hf = {0};
    size_t first, header, last, body_start, k;

    if (size < 8 || size > 65536)
        return 0;

    /*
     * Admit one Content-Type header and no other SIP headers. In particular,
     * mutated inputs cannot reach Content-Length parsing on the way to SDP.
     * The message bytes themselves remain unchanged for parse_msg.
     */
    for (first = 0; first < size && data[first] != '\n'; first++)
        ;
    if (first == 0 || first == size)
        return 0;

    header = first + 1;
    if (header + 2 >= size ||
        (data[header] != 'C' && data[header] != 'c') ||
        data[header + 1] != ':')
        return 0;

    for (last = header + 2; last < size && data[last] != '\n'; last++)
        ;
    if (last == size || last + 1 >= size)
        return 0;

    if (data[last + 1] == '\n')
        body_start = last + 2;
    else if (data[last + 1] == '\r' &&
             last + 2 < size && data[last + 2] == '\n')
        body_start = last + 3;
    else
        return 0;

    if (body_start >= size)
        return 0;

    /* Do not permit a CR to introduce a concealed header line. */
    for (k = 0; k < last; k++) {
        if (data[k] == '\r' && k + 1 != first && k + 1 != last)
            return 0;
    }

    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Exercise the multipart SDP header parser on the same header first. */
    get_sdp_hdr_field(msg.buf + header, msg.buf + last + 1, &hf);
    if (hf.type == HDR_CONTENTTYPE_T && hf.body.s != NULL &&
        hf.body.len > 0 && (size_t)hf.body.len <= last - header) {
        unsigned int mime;
        decode_mime_type(hf.body.s, hf.body.s + hf.body.len, &mime);
    }
    clean_hdr_field(&hf);

    /* Preserve the reference harness's unmodified bytes-to-SIP mapping. */
    parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}