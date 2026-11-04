#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char hex[] = "0123456789abcdef";
    char first[65], second[65], source[2048];
    char *code;
    mrb_state *mrb;
    int n;
    size_t i;

    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    /* Keep the recorded PoC's bytes-to-mrb_load_string mapping intact. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    /* Embed fuzz-controlled binary string contents as Ruby hex escapes. */
    for (i = 0; i < 16; ++i) {
        uint8_t a = data[(3 + i) % size];
        uint8_t b = data[(size / 2 + i) % size];
        first[4 * i] = second[4 * i] = '\\';
        first[4 * i + 1] = second[4 * i + 1] = 'x';
        first[4 * i + 2] = hex[a >> 4];
        first[4 * i + 3] = hex[a & 15];
        second[4 * i + 2] = hex[b >> 4];
        second[4 * i + 3] = hex[b & 15];
    }
    first[64] = second[64] = '\0';

    n = snprintf(source, sizeof(source),
        "seed = \"%s\"\n"
        "alternate = \"%s\"\n"
        "mode = %u\n"
        "repeat = %u\n"
        "pressure = %u\n"
        "seed << alternate if (mode & 1) != 0\n"
        "seed = seed * (repeat + 1)\n"
        "h = {}\n"
        "live = []\n"
        "i = 0\n"
        "while i < 25\n"
        "  key = seed.dup\n"
        "  key << i.to_s\n"
        "  key.replace(alternate + i.to_s) if (mode & 2) != 0 && (i & 1) != 0\n"
        "  live << key\n"
        "  h[key] = i\n"
        "  i += 1\n"
        "end\n"
        "seed.replace(alternate) if (mode & 4) != 0\n"
        "live = h.keys if (mode & 8) != 0\n"
        "j = 0\n"
        "while j < pressure\n"
        "  junk = seed.dup\n"
        "  junk << j.to_s\n"
        "  GC.start if (j & 31) == 0\n"
        "  j += 1\n"
        "end\n"
        "i = 0\n"
        "while i < 25\n"
        "  h[live[i]] = h[live[i]]\n"
        "  i += 1\n"
        "end\n",
        first, second,
        (unsigned)data[2 % size],
        (unsigned)data[1 % size],
        (unsigned)data[0]);

    mrb = mrb_open();
    if (mrb) {
        /* Exercise direct String-key hashing before replaying the anchor. */
        if (n > 0 && (size_t)n < sizeof(source)) {
            mrb_load_nstring(mrb, source, (size_t)n);
        }
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(code);
    return 0;
}