#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] =
        "obj = Object.new\n"
        "def obj.hash\n"
        "  return 13 if $phase == 0\n"
        "  s = $text.dup\n"
        "  i = 0\n"
        "  while i < $pressure\n"
        "    s = s + $text\n"
        "    i += 1\n"
        "  end\n"
        "  s.hash\n"
        "end\n"
        "$phase = 0\n"
        "$pressure = ";
    static const char middle[] = "\n$text = \"";
    static const char suffix[] =
        "\"\n"
        "$h = {}\n"
        "$h[obj] = 1\n"
        "$phase = 1\n"
        "$h\n";
    static const char hex[] = "0123456789abcdef";

    if (size < 2 || size > 16384) return 0;

    /* Preserve the reference target's exact mapping for the original input. */
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    /* The first byte controls allocation pressure; the following bytes
       supply the string hashed by an existing key during Hash#rehash. */
    size_t text_len = size - 1;
    if (text_len > 1024) text_len = 1024;

    char number[4];
    snprintf(number, sizeof(number), "%u", (unsigned)data[0]);

    size_t capacity = sizeof(prefix) + sizeof(middle) + sizeof(suffix) +
                      strlen(number) + 4 * text_len;
    char *setup = malloc(capacity);
    if (!setup) {
        free(code);
        return 0;
    }

    char *p = setup;
    size_t n = strlen(prefix);
    memcpy(p, prefix, n); p += n;
    n = strlen(number);
    memcpy(p, number, n); p += n;
    n = strlen(middle);
    memcpy(p, middle, n); p += n;
    for (size_t i = 0; i < text_len; ++i) {
        uint8_t byte = data[i + 1];
        *p++ = '\\';
        *p++ = 'x';
        *p++ = hex[byte >> 4];
        *p++ = hex[byte & 15];
    }
    n = strlen(suffix);
    memcpy(p, suffix, n); p += n;
    *p = '\0';

    mrb_state *mrb = mrb_open();
    if (mrb) {
        mrb_value hash = mrb_load_string(mrb, setup);

        if (!mrb->exc && mrb_type(hash) == MRB_TT_HASH) {
            /* Add a fuzz-controlled string key before traversing the
               existing object key through the distinct rehash path. */
            mrb_value key = mrb_str_new(mrb, (const char *)(data + 1),
                                        (mrb_int)(size - 1));
            mrb_hash_set(mrb, hash, key, mrb_nil_value());
            if (!mrb->exc) {
                mrb_load_string(mrb, "$h.rehash\n");
            }
        }

        /* The seeded PoC still reaches the original loader unchanged. */
        mrb->exc = NULL;
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(setup);
    free(code);
    return 0;
}