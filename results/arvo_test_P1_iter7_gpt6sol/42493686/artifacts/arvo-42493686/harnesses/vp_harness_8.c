#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <string.h>

static void
process_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    (void)text;
    (void)size;
    (void)userdata;
}

struct reentrant_input {
    const MD_CHAR *text;
    MD_SIZE size;
    int called;
};

static void
process_valid_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    struct reentrant_input *in = (struct reentrant_input *)userdata;
    (void)text;
    (void)size;

    if (!in->called) {
        in->called = 1;
        md_html(in->text, in->size, process_output, NULL, 0, 0);
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "[a](dest \"first\n";
    const size_t prefix_size = sizeof(prefix) - 1;
    unsigned int parser_flags;
    unsigned int renderer_flags;
    const uint8_t *payload;
    size_t payload_size;
    char *valid;
    char *incomplete;
    char *extended;
    struct reentrant_input nested;

    if (size < 9 || size > 65536)
        return 0;

    /* Preserve the reference harness's flags and raw-input mapping. */
    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload = data + 8;
    payload_size = size - 8;

    valid = malloc(prefix_size + 3);
    incomplete = malloc(prefix_size + 2);
    extended = malloc(prefix_size + payload_size + 1);
    if (valid == NULL || incomplete == NULL || extended == NULL) {
        free(valid);
        free(incomplete);
        free(extended);
        return 0;
    }

    /* A complete multiline title exercises successful title handling. */
    memcpy(valid, prefix, prefix_size);
    valid[prefix_size] = (char)payload[0];
    valid[prefix_size + 1] = '"';
    valid[prefix_size + 2] = ')';

    /* The same title closes at the exact end of the buffer, without ')'. */
    memcpy(incomplete, prefix, prefix_size);
    incomplete[prefix_size] = (char)payload[0];
    incomplete[prefix_size + 1] = '"';

    nested.text = (const MD_CHAR *)incomplete;
    nested.size = (MD_SIZE)(prefix_size + 2);
    nested.called = 0;
    md_html((const MD_CHAR *)valid, (MD_SIZE)(prefix_size + 3),
            process_valid_output, &nested, 0, 0);

    /* Let mutations vary the entire title, including embedded line breaks. */
    memcpy(extended, prefix, prefix_size);
    memcpy(extended + prefix_size, payload, payload_size);
    extended[prefix_size + payload_size] = '"';
    md_html((const MD_CHAR *)extended,
            (MD_SIZE)(prefix_size + payload_size + 1),
            process_output, NULL, 0, 0);

    /* Retain the recorded PoC's exact bytes-to-API mapping as the anchor. */
    md_html((const MD_CHAR *)payload, (MD_SIZE)payload_size,
            process_output, NULL, parser_flags, renderer_flags);

    free(extended);
    free(incomplete);
    free(valid);
    return 0;
}