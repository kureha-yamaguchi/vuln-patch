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
    static const char scaffold[] =
        "[x](dest \"first\nsecond\")\n\n"
        "| h |\n"
        "| --- |\n"
        "| [a](";
    unsigned int parser_flags;
    unsigned int renderer_flags;
    size_t payload_size;
    size_t scaffold_size = sizeof(scaffold) - 1;
    uint8_t *table_input;

    if(size < 8 || size > (1u << 20))
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload_size = size - 8;

    /* Exercise multiline link-title handling before the table-row path.
     * The final row remains unterminated, with its destination supplied
     * verbatim by the fuzzer through the exact-size input buffer. */
    table_input = malloc(scaffold_size + payload_size);
    if(table_input != NULL) {
        memcpy(table_input, scaffold, scaffold_size);
        memcpy(table_input + scaffold_size, data + 8, payload_size);
        md_html((const MD_CHAR *)table_input,
                (MD_SIZE)(scaffold_size + payload_size),
                process_output, NULL, MD_FLAG_TABLES, 0);
        free(table_input);
    }

    /* Preserve the reference harness's PoC-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)payload_size,
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}