#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char setup_format[] =
        "class H5Matcher\n"
        "  def ===(x)\n"
        "    saved = x.dup\n"
        "    $h5_bytes = nil\n"
        "    i = 0\n"
        "    while i < $h5_count\n"
        "      saved.dup.hash\n"
        "      i += 1\n"
        "    end\n"
        "    GC.start\n"
        "    saved.hash\n"
        "    x.hash\n"
        "    false\n"
        "  end\n"
        "end\n"
        "$h5_count = %u\n"
        "$h5_mode = %u\n";

    static const char prefix[] = "$h5_bytes = \"";
    static const char suffix[] =
        "\"\n"
        "case $h5_bytes\n"
        "when [H5Matcher.new]\n"
        "  nil\n"
        "end\n";
    static const char hex[] = "0123456789abcdef";

    char setup[sizeof(setup_format) + 32];
    char *code, *variant, *p;
    mrb_state *mrb;
    size_t i, variant_size;

    if (size < 1 ||
        size > (SIZE_MAX - sizeof(prefix) - sizeof(suffix)) / 4) {
        return 0;
    }

    /* Preserve the reference target's exact bytes-to-source mapping. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    variant_size = (sizeof(prefix) - 1) + 4 * size + (sizeof(suffix) - 1);
    variant = malloc(variant_size + 1);
    if (!variant) {
        free(code);
        return 0;
    }

    p = variant;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;
    for (i = 0; i < size; ++i) {
        *p++ = '\\';
        *p++ = 'x';
        *p++ = hex[data[i] >> 4];
        *p++ = hex[data[i] & 15];
    }
    memcpy(p, suffix, sizeof(suffix));

    snprintf(setup, sizeof(setup), setup_format,
             (unsigned)data[0], (unsigned)data[size / 2]);

    mrb = mrb_open();
    if (mrb) {
        /* This entry point installs the GC-sensitive === callback. */
        mrb_load_string_cxt(mrb, setup, NULL);
        /* Array#=== dispatches to the matcher through mrb_obj_ceqq. */
        mrb_load_string(mrb, variant);
        /* Replay the unmodified seed through the reference entry point. */
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(variant);
    free(code);
    return 0;
}