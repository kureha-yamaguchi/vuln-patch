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
    static const char scaffold[] = "| h |\n| --- |\n| [a](";
    unsigned int parser_flags, renderer_flags;
    const uint8_t *suffix;
    size_t suffix_size, i, scaffold_size = sizeof(scaffold) - 1;
    char *table;

    if (size < 8)
        return 0;

    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);

    /* The first payload byte selects a length; the selected bytes form the
       unfinished link destination in the table's final body row. */
    suffix = data + 8;
    suffix_size = 0;
    if (size > 8) {
        size_t available = size - 9;
        suffix = data + 9;
        suffix_size = data[8];
        if (suffix_size > available)
            suffix_size = available;

        /* Keep the final line of the selected slice so a fuzzed newline
           cannot move the candidate link out of the table's final row. */
        for (i = 0; i < suffix_size; i++) {
            if (suffix[i] == '\n' || suffix[i] == '\r') {
                suffix += i + 1;
                suffix_size -= i + 1;
                i = (size_t)-1;
            }
        }
    }

    table = malloc(scaffold_size + suffix_size);
    if (table == NULL)
        return 0;
    memcpy(table, scaffold, scaffold_size);
    if (suffix_size != 0)
        memcpy(table + scaffold_size, suffix, suffix_size);

    md_html((const MD_CHAR *)table, (MD_SIZE)(scaffold_size + suffix_size),
            process_output, NULL, MD_FLAG_TABLES, 0);
    free(table);

    /* Preserve the reference target's mapping for the recorded PoC. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}