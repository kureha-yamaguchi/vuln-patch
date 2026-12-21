#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char hex[] = "0123456789abcdef";
    static const char prefix[] = "f = Fiber.new do\n  [\n";
    static const char suffix[] = "  ]\nend\nf.resume\n";
    char fiber_code[4096];
    char *code;
    size_t limit, pos, i, j;
    mrb_state *mrb;

    if (size < 1 || size == (size_t)-1) {
        return 0;
    }

    /* Keep the reference harness's byte-to-API mapping for the anchor. */
    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /*
     * Compile symbol references into a Fiber body, then resume it. Escaping
     * preserves every selected byte value in the symbol names while keeping
     * the Ruby scaffold syntactically valid for the recorded PoC.
     */
    limit = size < 512 ? size : 512;
    pos = 0;
    memcpy(fiber_code + pos, prefix, sizeof(prefix) - 1);
    pos += sizeof(prefix) - 1;

    for (i = 0; i < limit; i += 8) {
        fiber_code[pos++] = ':';
        fiber_code[pos++] = '"';
        for (j = i; j < limit && j - i < 8; ++j) {
            fiber_code[pos++] = '\\';
            fiber_code[pos++] = 'x';
            fiber_code[pos++] = hex[data[j] >> 4];
            fiber_code[pos++] = hex[data[j] & 15];
        }
        fiber_code[pos++] = '"';
        if (j < limit) {
            fiber_code[pos++] = ',';
        }
        fiber_code[pos++] = '\n';
    }

    memcpy(fiber_code + pos, suffix, sizeof(suffix) - 1);
    pos += sizeof(suffix) - 1;
    fiber_code[pos] = '\0';

    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, fiber_code);
        mrb_close(mrb);
    }

    /* A fresh state preserves the original PoC's execution setup. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(code);
    return 0;
}