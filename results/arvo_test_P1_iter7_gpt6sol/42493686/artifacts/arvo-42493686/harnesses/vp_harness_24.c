#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

struct captured_output {
    char bytes[4096];
    size_t size;
    int overflow;
};

static void
capture_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    struct captured_output *out = (struct captured_output *)userdata;
    if ((size_t)size > sizeof(out->bytes) - out->size) {
        out->overflow = 1;
        return;
    }
    memcpy(out->bytes + out->size, text, (size_t)size);
    out->size += (size_t)size;
}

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
    static const char title_prefix[] = "[a](u \"first";
    static const char title_suffix[] = "\nsecond\")";
    static const char table_prefix[] = "| h |\n| --- |\n| [a](u";
    static const char hex[] = "abcdefghijklmnop";
    char title[160];
    char table[64];
    size_t i, n, len, table_len;
    unsigned int parser_flags, renderer_flags;
    struct captured_output plain = {{0}, 0, 0};
    struct captured_output tables = {{0}, 0, 0};
    int plain_result, tables_result;

    if (size < 8)
        return 0;

    /* Preserve the reference harness's flags and unmodified input slice. */
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);

    /*
     * Exercise multiline link-title assembly before the EOF candidate.
     * Keeping the variable title text in the link grammar makes this route
     * reachable even when the seed contains Markdown delimiters or newlines.
     */
    len = sizeof(title_prefix) - 1;
    memcpy(title, title_prefix, len);
    n = size - 8;
    if (n > 96)
        n = 96;
    for (i = 0; i < n; i++)
        title[len++] = hex[data[8 + i] & 15];
    memcpy(title + len, title_suffix, sizeof(title_suffix) - 1);
    len += sizeof(title_suffix) - 1;

    plain_result = md_html(title, len, capture_output, &plain, 0, 0);
    tables_result = md_html(title, len, capture_output, &tables,
                            MD_FLAG_TABLES, 0);
    /* A paragraph without table syntax must render identically in both modes. */
    if (plain_result == 0 && tables_result == 0 &&
        !plain.overflow && !tables.overflow &&
        (plain.size != tables.size ||
         memcmp(plain.bytes, tables.bytes, plain.size) != 0)) {
        fprintf(stderr, "[oracle:table-flag-paragraph] non-table output disagreed\n");
        abort();
    }

    /*
     * H3: analyze an unfinished link in the final table body row. Its
     * destination byte and ending form are taken directly from fuzz input;
     * no readable byte is supplied after the resulting Markdown buffer.
     */
    if (size >= 10) {
        table_len = sizeof(table_prefix) - 1;
        memcpy(table, table_prefix, table_len);
        table[table_len++] = (char)data[8];

        if (data[9] & 2) {
            static const char link_title[] = " \"t\"";
            memcpy(table + table_len, link_title, sizeof(link_title) - 1);
            table_len += sizeof(link_title) - 1;
        }
        if (data[9] & 1)
            table[table_len++] = ' ';

        md_html(table, table_len, process_output, NULL, MD_FLAG_TABLES, 0);
    }

    /* Retain the recorded PoC's exact bytes-to-API mapping as the anchor. */
    md_html(data + 8, size - 8, process_output, NULL,
            parser_flags, renderer_flags);
    return 0;
}