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
#include <string.h>

int get_to_uid(str *uid, struct sip_msg *msg);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "INVITE sip:b@example.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP example.org;branch=z9hG4bKf\r\n"
        "Content-Length: ";
    static const char suffix[] =
        "\r\nTo: <sip:b@example.org>\r\n\r\n";

    const uint8_t *field = data;
    size_t field_len = size;
    size_t i, prefix_len = sizeof(prefix) - 1;
    size_t suffix_len = sizeof(suffix) - 1;
    size_t fold, probe_len, aux_len;
    char *probe_buf, *aux_buf;
    sip_msg_t probe = {0};
    sip_msg_t aux = {0};
    sip_msg_t original = {0};
    str uid = {0};

    if (size < 2 || size > 4096)
        return 0;

    /* The PoC supplies "L:3 ". Use its value, not its compact name, in
     * a long-form Content-Length header. Other inputs retain their bytes. */
    for (i = 0; i + 1 < size; ++i) {
        if (data[i] == 'L' && data[i + 1] == ':') {
            field = data + i + 2;
            field_len = size - i - 2;
        }
    }

    /* Put a folding LF immediately before a fuzz-controlled final space
     * or tab. The primary message ends at that final byte. */
    fold = field_len >= 2 &&
           (field[field_len - 1] == ' ' || field[field_len - 1] == '\t');
    probe_len = prefix_len + field_len + fold;
    aux_len = probe_len + suffix_len;
    probe_buf = malloc(probe_len);
    aux_buf = malloc(aux_len);
    if (!probe_buf || !aux_buf) {
        free(probe_buf);
        free(aux_buf);
        return 0;
    }

    memcpy(probe_buf, prefix, prefix_len);
    memcpy(probe_buf + prefix_len, field, field_len - fold);
    if (fold)
        probe_buf[prefix_len + field_len - 1] = '\n';
    if (fold)
        probe_buf[prefix_len + field_len] = (char)field[field_len - 1];

    /* First exercise a distinct lazy-header lookup on the same folded
     * value, with a terminator and To header supplied after it. */
    memcpy(aux_buf, probe_buf, probe_len);
    memcpy(aux_buf + probe_len, suffix, suffix_len);
    aux.buf = aux_buf;
    aux.len = aux_len;
    if (parse_msg(aux.buf, aux.len, &aux) == 0)
        get_to_uid(&uid, &aux);
    free_sip_msg(&aux);
    free(aux_buf);

    /* Here end is immediately after the fuzz-controlled value. */
    probe.buf = probe_buf;
    probe.len = probe_len;
    if (parse_msg(probe.buf, probe.len, &probe) == 0)
        parse_headers(&probe, HDR_CONTENTLENGTH_F, 1);
    free_sip_msg(&probe);
    free(probe_buf);

    /* Preserve the reference target's unmodified bytes-to-parse_msg
     * mapping for the recorded seed and its mutations. */
    original.buf = (char *)data;
    original.len = size;
    parse_msg(original.buf, original.len, &original);
    free_sip_msg(&original);
    return 0;
}