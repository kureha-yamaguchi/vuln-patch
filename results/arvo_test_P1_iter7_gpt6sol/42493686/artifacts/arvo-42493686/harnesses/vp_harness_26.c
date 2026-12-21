#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t hash;
    uint64_t length;
} OutputDigest;

static void
collect_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    OutputDigest *digest = (OutputDigest *)userdata;
    MD_SIZE i;

    for(i = 0; i < size; i++) {
        digest->hash ^= (unsigned char)text[i];
        digest->hash *= UINT64_C(1099511628211);
    }
    digest->length += size;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "[a](dest \"first\nsecond\")\n\n"
        "| h |\n| --- |\n| [a](";
    static const char suffix[] = ") |\n\n";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = sizeof(suffix) - 1;
    const uint8_t *payload;
    size_t payload_size, tail, i, safe_len;
    unsigned parser_flags, renderer_flags;
    char *input;
    OutputDigest a = { UINT64_C(1469598103934665603), 0 };
    OutputDigest b = { UINT64_C(1469598103934665603), 0 };
    int ra, rb;

    if(size < 8 || size > (1u << 20))
        return 0;

    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    payload = data + 8;
    payload_size = size - 8;

    if(payload_size > SIZE_MAX - prefix_len - suffix_len)
        return 0;
    safe_len = prefix_len + payload_size + suffix_len;
    input = (char *)malloc(safe_len);
    if(input == NULL)
        return 0;

    memcpy(input, prefix, prefix_len);
    memcpy(input + prefix_len, payload, payload_size);
    memcpy(input + prefix_len + payload_size, suffix, suffix_len);

    /*
     * The multiline title exercises title-line merging before the table's
     * fuzz-controlled link is examined. With no BOM at the start, enabling
     * BOM skipping must not change the rendered output.
     */
    ra = md_html(input, safe_len, collect_output, &a, MD_FLAG_TABLES, 0);
    rb = md_html(input, safe_len, collect_output, &b, MD_FLAG_TABLES,
                 MD_HTML_FLAG_SKIP_UTF8_BOM);
    if(ra == 0 && rb == 0 &&
       (a.length != b.length || a.hash != b.hash)) {
        fprintf(stderr, "[oracle:bom-table-output] non-BOM output disagreed\n");
        abort();
    }

    /* Keep the final body row on one line and let its link reach EOF. */
    tail = 0;
    for(i = 0; i < payload_size; i++) {
        if(payload[i] == '\n' || payload[i] == '\r')
            tail = i + 1;
    }
    memcpy(input + prefix_len, payload + tail, payload_size - tail);
    md_html(input, prefix_len + payload_size - tail,
            collect_output, &a, MD_FLAG_TABLES, 0);
    free(input);

    /* Preserve the reference harness's exact flags-and-payload mapping. */
    md_html(payload, payload_size, collect_output, &a,
            parser_flags, renderer_flags);
    return 0;
}