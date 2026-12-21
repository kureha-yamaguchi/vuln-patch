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

/* These public entry points are declared in the supplied call graph. */
extern int sr_kemi_hdr_remove(sip_msg_t *msg, str *hname);
extern int sr_hdr_add(sip_msg_t *msg, str *sname, str *sbody);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static const char prefix[] =
        "OPTIONS sip:a@example.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP host.example.org;branch=z9hG4bK1\r\n"
        "X-Fuzz: old\r\n";
    sip_msg_t msg = {0};
    sip_msg_t original = {0};
    str name = {(char *)"X-Fuzz", 6};
    str body = {(char *)"inserted", 8};
    size_t cut = 0, i, extra, len;
    char *buf;

    if (!initialized) {
        ksr_hname_init_index();
        initialized = 1;
    }
    if (size > 65536)
        return 0;

    /*
     * The seed's final line is the complete, unterminated header. Preserve
     * that line byte-for-byte after a request and Via that parse_msg can
     * finish parsing before the KEMI operation scans the remaining headers.
     */
    for (i = 0; i + 1 < size; ++i) {
        if (data[i] == '\n')
            cut = i + 1;
    }
    extra = cut ? 0 : 2; /* Supply a compact name if no line was carved. */
    len = sizeof(prefix) - 1 + extra + size - cut;
    buf = (char *)malloc(len);
    if (buf == NULL)
        return 0;

    memcpy(buf, prefix, sizeof(prefix) - 1);
    if (extra)
        memcpy(buf + sizeof(prefix) - 1, "L:", 2);
    memcpy(buf + sizeof(prefix) - 1 + extra, data + cut, size - cut);

    msg.buf = buf;
    msg.len = (unsigned int)len;
    if (parse_msg(msg.buf, msg.len, &msg) == 0) {
        /* This KEMI header operation must scan past Via to the fuzzed field. */
        sr_kemi_hdr_remove(&msg, &name);
        sr_hdr_add(&msg, &name, &body);
    }
    free_sip_msg(&msg);
    free(buf);

    /* Retain the reference target's unmodified bytes-to-parser mapping. */
    original.buf = (char *)data;
    original.len = (unsigned int)size;
    parse_msg(original.buf, original.len, &original);
    free_sip_msg(&original);
    return 0;
}