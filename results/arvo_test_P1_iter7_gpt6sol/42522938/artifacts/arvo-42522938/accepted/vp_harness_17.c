#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] =
        "class VariantMatcher\n"
        "  def initialize(s, n)\n"
        "    @seed = s\n"
        "    @pressure = n\n"
        "  end\n"
        "  def ===(other)\n"
        "    transient = @seed.dup\n"
        "    @seed = nil\n"
        "    @pressure.times { transient = transient + 'x' }\n"
        "    GC.start\n"
        "    transient.hash\n"
        "    other.hash\n"
        "    false\n"
        "  end\n"
        "end\n"
        "subject = \"";
    static const char suffix_start[] =
        "\"\ncase subject\nwhen [VariantMatcher.new(subject, ";
    static const char suffix_end[] =
        ")]\n  1\nend\n";
    static const char hex[] = "0123456789abcdef";

    char *variant;
    char *original;
    char *p;
    unsigned int pressure;
    mrb_state *mrb;
    mrb_value str;
    size_t i;
    size_t variant_capacity;

    if (size < 1 || size > 16384) {
        return 0;
    }

    /* Use the first byte's entire range to control allocation pressure. */
    pressure = data[0];
    variant_capacity = sizeof(prefix) + 4 * size +
                       sizeof(suffix_start) + sizeof(suffix_end) + 4;
    variant = malloc(variant_capacity);
    original = malloc(size + 1);
    if (!variant || !original) {
        free(variant);
        free(original);
        return 0;
    }

    p = variant;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;
    for (i = 0; i < size; i++) {
        *p++ = '\\';
        *p++ = 'x';
        *p++ = hex[data[i] >> 4];
        *p++ = hex[data[i] & 15];
    }
    memcpy(p, suffix_start, sizeof(suffix_start) - 1);
    p += sizeof(suffix_start) - 1;
    if (pressure >= 100) *p++ = (char)('0' + pressure / 100);
    if (pressure >= 10) *p++ = (char)('0' + (pressure / 10) % 10);
    *p++ = (char)('0' + pressure % 10);
    memcpy(p, suffix_end, sizeof(suffix_end) - 1);
    p += sizeof(suffix_end) - 1;
    *p = '\0';

    memcpy(original, data, size);
    original[size] = '\0';

    /* Exercise string storage and the case/when callback before the anchor. */
    mrb = mrb_open();
    if (mrb) {
        str = mrb_str_new(mrb, (const char *)data, (mrb_int)size);
        (void)mrb_str_hash(mrb, str);
        mrb_load_string(mrb, variant);
        mrb_close(mrb);
    }

    /* Preserve the reference harness's exact bytes-to-API mapping. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, original);
        mrb_close(mrb);
    }

    free(original);
    free(variant);
    return 0;
}