#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "$case_payload = \"";
    static const char middle[] = "\"\n$case_gc_load = ";
    static const char suffix[] =
        "\n"
        "class CaseMatcher\n"
        "  def initialize(s)\n"
        "    @s = s\n"
        "  end\n"
        "  def ===(value)\n"
        "    s = @s\n"
        "    @s = nil\n"
        "    garbage = $case_payload + (\"x\" * $case_gc_load)\n"
        "    garbage = nil\n"
        "    GC.start\n"
        "    s.hash\n"
        "    @s = s\n"
        "    false\n"
        "  end\n"
        "end\n"
        "$case_matcher = CaseMatcher.new($case_payload.dup)\n"
        "$case_array = [$case_matcher]\n"
        "case $case_payload\n"
        "when $case_array\n"
        "  nil\n"
        "when $case_matcher\n"
        "  nil\n"
        "end\n";
    static const char second_case[] =
        "case $case_payload\n"
        "when $case_array\n"
        "  nil\n"
        "end\n";
    static const char hex[] = "0123456789abcdef";

    char *code, *variant, *p;
    size_t capacity;
    mrb_state *mrb;

    if (size < 1)
        return 0;

    /* Preserve the reference target's exact mapping for the PoC call. */
    if (size == SIZE_MAX)
        return 0;
    code = malloc(size + 1);
    if (!code)
        return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    if (size > (SIZE_MAX - sizeof(prefix) - sizeof(middle) -
                sizeof(suffix) - 8) / 4) {
        free(code);
        return 0;
    }
    capacity = 4 * size + sizeof(prefix) + sizeof(middle) +
               sizeof(suffix) + 8;
    variant = malloc(capacity);
    if (variant) {
        p = variant;
        memcpy(p, prefix, sizeof(prefix) - 1);
        p += sizeof(prefix) - 1;

        /* Escape arbitrary bytes only for the separate case/when scaffold. */
        for (size_t i = 0; i < size; ++i) {
            *p++ = '\\';
            *p++ = 'x';
            *p++ = hex[data[i] >> 4];
            *p++ = hex[data[i] & 15];
        }
        memcpy(p, middle, sizeof(middle) - 1);
        p += sizeof(middle) - 1;
        p += sprintf(p, "%u", (unsigned)data[0]);
        memcpy(p, suffix, sizeof(suffix) - 1);
        p += sizeof(suffix) - 1;
        *p = '\0';

        mrb = mrb_open();
        if (mrb) {
            /* Exercise case/when dispatch and its GC-sensitive === callback. */
            mrb_load_string(mrb, variant);
            /* A distinct public loading entry point reuses the fuzzed state. */
            mrb_load_nstring_cxt(mrb, second_case,
                                 sizeof(second_case) - 1, NULL);
            mrb_close(mrb);
        }
        free(variant);
    }

    /* A fresh VM keeps the recorded PoC's original execution conditions. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}