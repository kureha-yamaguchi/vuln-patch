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

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "| h |\n| --- |\n| [a](";
    unsigned int parser_flags;
    unsigned int renderer_flags;
    const uint8_t *payload;
    size_t payload_size;
    size_t prefix_size = sizeof(prefix) - 1;
    char *table_input;

    if(size < 8)
        return 0;

    /* Preserve the reference target's two native-endian flag words and its
     * exact, unmodified Markdown input for the anchored call below. */
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    payload = data + 8;
    payload_size = size - 8;

    if(payload_size > SIZE_MAX - prefix_size)
        return 0;

    /* First exercise normal-inline processing of a table body cell. The
     * fuzzer controls everything after "[a](", including the byte at EOF. */
    table_input = malloc(prefix_size + payload_size);
    if(table_input == NULL)
        return 0;
    memcpy(table_input, prefix, prefix_size);
    memcpy(table_input + prefix_size, payload, payload_size);

    md_html(table_input, prefix_size + payload_size, process_output, NULL,
            parser_flags | MD_FLAG_TABLES, renderer_flags);
    free(table_input);

    /* Retain the recorded PoC's original bytes-to-API mapping. */
    md_html(payload, payload_size, process_output, NULL,
            parser_flags, renderer_flags);
    return 0;
}