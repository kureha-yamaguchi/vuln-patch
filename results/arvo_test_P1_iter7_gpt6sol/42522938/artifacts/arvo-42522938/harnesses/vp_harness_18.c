#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] =
        "module FuzzConstRoute\n"
        "  def self.const_missing(name)\n"
        "    text = \"";
    static const char after_text[] =
        "\"\n"
        "    mirror = text.dup\n"
        "    i = 0\n"
        "    while i < ";
    static const char before_width[] =
        "\n"
        "      scratch = \"x\" * ";
    static const char suffix[] =
        "\n"
        "      scratch.hash\n"
        "      i += 1\n"
        "    end\n"
        "    GC.start\n"
        "    mirror.hash\n"
        "    text.hash\n"
        "    name.to_s.hash\n"
        "    text\n"
        "  end\n"
        "end\n"
        "FuzzConstRoute::Absent\n";
    static const char hex[] = "0123456789abcdef";
    char *code, *variant, *p;
    mrb_state *mrb;
    mrb_value result;
    size_t i, capacity;
    unsigned pressure, width;

    if (size < 1 || size > (SIZE_MAX - 2048) / 4) return 0;

    /* Preserve the reference harness's exact mapping for the PoC. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    pressure = data[0];
    width = size > 1 ? data[1] : 0;
    capacity = size * 4 + 2048;
    variant = malloc(capacity);
    if (variant) {
        p = variant;
        memcpy(p, prefix, sizeof(prefix) - 1);
        p += sizeof(prefix) - 1;

        /* The remaining bytes control the string hashed inside const_missing. */
        for (i = 2; i < size; ++i) {
            *p++ = '\\';
            *p++ = 'x';
            *p++ = hex[data[i] >> 4];
            *p++ = hex[data[i] & 15];
        }

        memcpy(p, after_text, sizeof(after_text) - 1);
        p += sizeof(after_text) - 1;
        p += sprintf(p, "%u", pressure);
        memcpy(p, before_width, sizeof(before_width) - 1);
        p += sizeof(before_width) - 1;
        p += sprintf(p, "%u", width);
        memcpy(p, suffix, sizeof(suffix));

        /* Exercise const_get -> const_missing and its GC-sensitive string hashes
           before running the unmodified PoC in a fresh interpreter. */
        mrb = mrb_open();
        if (mrb) {
            result = mrb_load_string(mrb, variant);
            if (mrb->exc == NULL && mrb_type(result) == MRB_TT_STRING) {
                mrb_funcall_argv(mrb, result, MRB_SYM(hash), 0, NULL);
            }
            mrb_close(mrb);
        }
        free(variant);
    }

    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}