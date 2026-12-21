#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "begin\nx = 0\n";
    static const char suffix[] = "\nensure\nnil\nend";
    static const char *const statements[] = {
        "x += 1\n", "x ||= 1\n", "x &&= 1\n", "x = 0\n"
    };
    char short_source[sizeof(prefix) + 8 * 8 + sizeof(suffix)];
    char *source, *code;
    size_t count, source_len, short_len, i;
    mrb_state *mrb;
    mrbc_context *c;

    if (size < 2 || size == SIZE_MAX) return 0;

    /* Use the full 16-bit field to control the ensure body's code size. */
    count = (size_t)data[0] | ((size_t)data[1] << 8);
    if (count > (SIZE_MAX - sizeof(prefix) - sizeof(suffix)) / 8) return 0;

    source = malloc(sizeof(prefix) + count * 8 + sizeof(suffix));
    code = malloc(size + 1);
    if (!source || !code) {
        free(source);
        free(code);
        return 0;
    }

    /* Preserve the reference harness's exact bytes-to-mrb_load_string mapping. */
    memcpy(code, data, size);
    code[size] = '\0';

    source_len = sizeof(prefix) - 1;
    short_len = source_len;
    memcpy(source, prefix, source_len);
    memcpy(short_source, prefix, short_len);

    for (i = 0; i < count; i++) {
        uint8_t choice = data[size > 2 ? 2 + i % (size - 2) : i % size] & 3;
        const char *stmt = statements[choice];
        size_t len = strlen(stmt);

        memcpy(source + source_len, stmt, len);
        source_len += len;
        if (i < 8) {
            memcpy(short_source + short_len, stmt, len);
            short_len += len;
        }
    }

    memcpy(source + source_len, suffix, sizeof(suffix) - 1);
    source_len += sizeof(suffix) - 1;
    source[source_len] = '\0';

    memcpy(short_source + short_len, suffix, sizeof(suffix) - 1);
    short_len += sizeof(suffix) - 1;
    short_source[short_len] = '\0';

    mrb = mrb_open();
    if (!mrb) {
        free(source);
        free(code);
        return 0;
    }
    c = mrbc_context_new(mrb);
    if (c) {
        struct mrb_parser_state *parser;
        c->no_exec = TRUE;

        /* Exercise the explicit parser/load-exec route on the same
           data-derived ensure body before the longer compiler route. */
        parser = mrb_parse_nstring(mrb, short_source, short_len, c);
        (void)mrb_load_exec(mrb, parser, c);

        (void)mrb_load_nstring_cxt(mrb, source, source_len, c);
        mrbc_context_free(mrb, c);
    }

    /* Keep the recorded PoC's original route intact, after the new work. */
    (void)mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(source);
    free(code);
    return 0;
}