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

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "INVITE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP a;branch=z9hG4bK1\r\n";
    static const char contact[] =
        "\r\nContact: <sip:a@b>\r\n\r\n";
    const uint8_t *field = data;
    size_t field_len = size;
    size_t i, marker = size;
    size_t lead_len, truncated_len, full_len;
    int add_name;
    char *full, *truncated;
    sip_msg_t msg = {0};
    sip_msg_t orig_inv = {0};

    if (size > 65536)
        return 0;

    /* Preserve the PoC's compact L: header and its unterminated value. */
    for (i = 0; i + 1 < size; ++i) {
        if ((data[i] == 'L' || data[i] == 'l') && data[i + 1] == ':')
            marker = i;
    }
    add_name = marker == size;
    if (!add_name) {
        field = data + marker;
        field_len = size - marker;
    }

    lead_len = sizeof(prefix) - 1 + (add_name ? 2 : 0);
    truncated_len = lead_len + field_len;
    full_len = truncated_len + sizeof(contact) - 1;

    full = (char *)malloc(full_len);
    truncated = (char *)malloc(truncated_len);
    if (!full || !truncated) {
        free(full);
        free(truncated);
        return 0;
    }

    memcpy(full, prefix, sizeof(prefix) - 1);
    if (add_name)
        memcpy(full + sizeof(prefix) - 1, "L:", 2);
    memcpy(full + lead_len, field, field_len);
    memcpy(full + truncated_len, contact, sizeof(contact) - 1);
    memcpy(truncated, full, truncated_len);

    /* First exercise Contact lookup with Contact after the fuzzed header. */
    msg.buf = full;
    msg.len = full_len;
    if (parse_msg(msg.buf, msg.len, &msg) == 0)
        parse_contact_header(&msg);
    free_sip_msg(&msg);
    free(full);

    /*
     * Keep the same Via-first lookup, but put the parser's end immediately
     * after the fuzzed Content-Length bytes. No terminator is synthesized.
     */
    msg = (sip_msg_t){0};
    msg.buf = truncated;
    msg.len = truncated_len;
    if (parse_msg(msg.buf, msg.len, &msg) == 0)
        parse_contact_header(&msg);
    free_sip_msg(&msg);
    free(truncated);

    /* Retain the reference harness's exact bytes-to-parse_msg mapping. */
    orig_inv.buf = (char *)data;
    orig_inv.len = size;
    parse_msg(orig_inv.buf, orig_inv.len, &orig_inv);
    free_sip_msg(&orig_inv);
    return 0;
}