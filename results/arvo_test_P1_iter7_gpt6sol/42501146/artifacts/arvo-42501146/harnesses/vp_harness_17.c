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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static const char prefix[] =
        "INVITE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/UDP host.example;branch=z9hG4bK1\r\n"
        "L:";
    static const char safe_suffix[] =
        "\r\nContact: <sip:a@b>\r\n\r\n";
    size_t field_offset = 0, field_size, i;
    size_t prefix_len = sizeof(prefix) - 1;
    size_t safe_len, main_len;
    char *safe_buf, *main_buf;
    sip_msg_t safe_msg = {0};
    sip_msg_t main_msg = {0};
    sip_msg_t raw_msg = {0};

    if (!initialized) {
        ksr_hname_init_index();
        initialized = 1;
    }
    if (size == 0 || size > 4096)
        return 0;

    /* The seed contains an L: header. Keep its entire value, including
       trailing whitespace, as the fuzz-controlled field. */
    for (i = 0; i + 1 < size; ++i) {
        if (data[i] == 'L' && data[i + 1] == ':') {
            field_offset = i + 2;
            break;
        }
    }
    field_size = size - field_offset;
    main_len = prefix_len + field_size;
    safe_len = main_len + sizeof(safe_suffix) - 1;

    safe_buf = malloc(safe_len);
    main_buf = malloc(main_len);
    if (!safe_buf || !main_buf) {
        free(safe_buf);
        free(main_buf);
        return 0;
    }

    memcpy(safe_buf, prefix, prefix_len);
    memcpy(main_buf, prefix, prefix_len);
    if (field_size) {
        memcpy(safe_buf + prefix_len, data + field_offset, field_size);
        memcpy(main_buf + prefix_len, data + field_offset, field_size);
    }
    memcpy(safe_buf + main_len, safe_suffix, sizeof(safe_suffix) - 1);

    /* Exercise a separate lazy header lookup on the same field while it
       has a terminator. This runs before the unterminated H1 path. */
    safe_msg.buf = safe_buf;
    safe_msg.len = safe_len;
    if (parse_msg(safe_msg.buf, safe_msg.len, &safe_msg) == 0)
        parse_contact_header(&safe_msg);
    free_sip_msg(&safe_msg);
    free(safe_buf);

    /* parse_msg stops at Via; patch_content_length must scan the later,
       fuzz-controlled compact header with end at the allocation boundary. */
    main_msg.buf = main_buf;
    main_msg.len = main_len;
    if (parse_msg(main_msg.buf, main_msg.len, &main_msg) == 0)
        patch_content_length(&main_msg, (unsigned int)size);
    free_sip_msg(&main_msg);
    free(main_buf);

    /* Preserve the reference target's unmodified bytes-to-parse_msg mapping. */
    raw_msg.buf = (char *)data;
    raw_msg.len = size;
    parse_msg(raw_msg.buf, raw_msg.len, &raw_msg);
    free_sip_msg(&raw_msg);

    return 0;
}