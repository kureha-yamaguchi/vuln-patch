#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

static void append_escaped_bytes(char **out, const uint8_t *bytes, size_t length)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < length; ++i) {
        unsigned int byte = bytes[i];
        *(*out)++ = '\\';
        *(*out)++ = 'x';
        *(*out)++ = hex[byte >> 4];
        *(*out)++ = hex[byte & 15];
    }
}

#define APPEND_LITERAL(out, literal) do {             \
    static const char text[] = literal;               \
    memcpy((out), text, sizeof(text) - 1);            \
    (out) += sizeof(text) - 1;                         \
} while (0)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *code;
    char *fiber_code;
    char *out;
    size_t symbol_length;
    mrb_state *mrb;

    if (size == 0 || size > (((size_t)-1) - 1024) / 4)
        return 0;

    /* Preserve the reference harness's exact bytes-to-string mapping. */
    code = malloc(size + 1);
    fiber_code = malloc(size * 4 + 1024);
    if (!code || !fiber_code) {
        free(code);
        free(fiber_code);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /*
     * These symbol literals always form valid Ruby source, so even a seed
     * that is invalid Ruby can enter the fiber VM. eval additionally runs
     * the complete, untruncated source inside the resumed fiber.
     */
    symbol_length = size < 64 ? size : 64;
    out = fiber_code;
    APPEND_LITERAL(out, "begin\nf = Fiber.new do\n  begin\n    :\"");
    append_escaped_bytes(&out, data, symbol_length);
    APPEND_LITERAL(out, "\"\n    :\"");
    append_escaped_bytes(&out, data + size - symbol_length, symbol_length);
    APPEND_LITERAL(out, "\"\n    eval(\"");
    append_escaped_bytes(&out, data, size);
    APPEND_LITERAL(out,
        "\")\n"
        "  rescue Exception\n"
        "  end\n"
        "end\n"
        "f.resume\n"
        "rescue Exception\n"
        "end\n");

    mrb = mrb_open();
    if (mrb) {
        /* Resume the input-bearing fiber before reproducing the anchor. */
        mrb_load_nstring(mrb, fiber_code, (size_t)(out - fiber_code));
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(fiber_code);
    free(code);
    return 0;
}