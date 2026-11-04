#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stdio.h>
#include <mruby/string.h>
#include <mruby/hash.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char hex[] = "0123456789abcdef";
    char *code, *literal, *scaffold;
    size_t payload_len, i, pos, capacity;
    int written;
    mrb_state *mrb;

    if (size < 4 || size > 131072) return 0;

    /* Preserve the reference harness's mapping for the recorded PoC. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    payload_len = data[3];
    if (payload_len > size - 4) payload_len = size - 4;

    literal = malloc(payload_len * 4 + 3);
    if (!literal) {
        free(code);
        return 0;
    }
    pos = 0;
    literal[pos++] = '"';
    for (i = 0; i < payload_len; ++i) {
        uint8_t byte = data[4 + i];
        literal[pos++] = '\\';
        literal[pos++] = 'x';
        literal[pos++] = hex[byte >> 4];
        literal[pos++] = hex[byte & 15];
    }
    literal[pos++] = '"';
    literal[pos] = '\0';

    capacity = pos + 2048;
    scaffold = malloc(capacity);
    if (scaffold) {
        written = snprintf(scaffold, capacity,
            "base = %s\n"
            "mode = %u\n"
            "limit = %u\n"
            "pressure = %u\n"
            "h = {}\n"
            "keys = []\n"
            "i = 0\n"
            "while i < limit\n"
            "  k = base.dup\n"
            "  k << i.to_s\n"
            "  h[k] = i\n"
            "  keys << k\n"
            "  i += 1\n"
            "end\n"
            "i = 0\n"
            "while i < pressure\n"
            "  t = base.dup\n"
            "  t << i.to_s\n"
            "  GC.start if (i & 63) == 0\n"
            "  i += 1\n"
            "end\n"
            "i = 0\n"
            "while i < limit\n"
            "  k = keys[i]\n"
            "  k << \"z\" if (mode & 1) != 0 && (i & 1) == 0\n"
            "  k = k.dup if (mode & 2) != 0\n"
            "  h[k] = i\n"
            "  h[k]\n"
            "  i += 1\n"
            "end\n"
            "h\n",
            literal, (unsigned)data[2], 12u + (unsigned)data[1],
            (unsigned)data[0]);

        if (written > 0 && (size_t)written < capacity) {
            mrb = mrb_open();
            if (mrb) {
                mrb_value hash = mrb_load_string(mrb, scaffold);

                if (!mrb->exc && mrb_type(hash) == MRB_TT_HASH) {
                    mrb_value key;
                    mrb_gc_protect(mrb, hash);
                    key = mrb_load_string(mrb, literal);

                    if (!mrb->exc && mrb_type(key) == MRB_TT_STRING) {
                        mrb_value shared;
                        mrb_gc_protect(mrb, key);
                        shared = mrb_str_dup(mrb, key);
                        mrb_gc_protect(mrb, shared);
                        mrb_hash_set(mrb, hash, shared,
                                     mrb_int_value(mrb, data[2]));
                    }
                }
                mrb_close(mrb);
            }
        }
        free(scaffold);
    }
    free(literal);

    /* Run the unchanged PoC mapping in a fresh state, as in the reference. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}