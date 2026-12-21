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

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t first_lf, header_lf, body_start, i;
    sip_msg_t msg = { };

    if (size < 8 || size > 65536)
        return 0;

    /*
     * Keep the recorded input's byte-for-byte mapping to parse_msg, but
     * admit only one SIP header: C: (compact Content-Type). In particular,
     * mutations cannot introduce a Content-Length header before the body.
     */
    for (first_lf = 0; first_lf < size && data[first_lf] != '\n'; first_lf++) {
        if (data[first_lf] == '\r' || data[first_lf] == '\0')
            return 0;
    }
    if (first_lf == 0 || first_lf > 256 || first_lf + 3 >= size)
        return 0;
    if ((data[first_lf + 1] != 'C' && data[first_lf + 1] != 'c') ||
            data[first_lf + 2] != ':')
        return 0;

    for (header_lf = first_lf + 3;
            header_lf < size && data[header_lf] != '\n'; header_lf++) {
        if (data[header_lf] == '\r') {
            if (header_lf + 1 >= size || data[header_lf + 1] != '\n')
                return 0;
        } else if (data[header_lf] != '\t' &&
                (data[header_lf] < 0x20 || data[header_lf] > 0x7e)) {
            return 0;
        }
    }
    if (header_lf >= size)
        return 0;

    i = header_lf + 1;
    if (i < size && data[i] == '\r')
        i++;
    if (i >= size || data[i] != '\n')
        return 0;
    body_start = i + 1;

    /* Exercise the delimiter-head search on the same body before parsing. */
    if (size - body_start < 2 ||
            ser_memmem(data + body_start, "--", size - body_start, 2) == NULL)
        return 0;

    msg.buf = (char *)data;
    msg.len = size;
    if (parse_msg(msg.buf, msg.len, &msg) < 0)
        goto cleanup;

    /* Only send a successfully decoded Content-Type into SDP parsing. */
    if (parse_content_type_hdr(&msg) > 0)
        parse_sdp(&msg);

cleanup:
    free_sip_msg(&msg);
    return 0;
}