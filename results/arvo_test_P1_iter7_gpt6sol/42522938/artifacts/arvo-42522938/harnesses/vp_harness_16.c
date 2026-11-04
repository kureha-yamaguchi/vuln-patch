#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdio.h>

static void append_text(char *dst, size_t *used, const char *text) {
    size_t len = strlen(text);
    memcpy(dst + *used, text, len);
    *used += len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char hex[] = "0123456789ABCDEF";
    char *code, *variant;
    size_t used;
    int written;
    mrb_state *mrb;

    if (size < 1 || size > (((size_t)-1) - 2048) / 4)
        return 0;

    /* Preserve the reference target's exact bytes-to-source mapping. */
    code = malloc(size + 1);
    variant = malloc(size * 4 + 2048);
    if (!code || !variant) {
        free(code);
        free(variant);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /*
     * The first byte controls allocation pressure without restricting its
     * range. The remaining bytes become a string hashed inside a case/when
     * matcher's === callback.
     */
    used = 0;
    append_text(variant, &used,
        "class FuzzCaseMatcher\n"
        "  def ===(v)\n"
        "    blob = \"");

    for (size_t i = 1; i < size; ++i) {
        unsigned char c = data[i];
        if (c >= 0x20 && c <= 0x7e &&
            c != '"' && c != '\\' && c != '#') {
            variant[used++] = (char)c;
        } else {
            variant[used++] = '\\';
            variant[used++] = 'x';
            variant[used++] = hex[c >> 4];
            variant[used++] = hex[c & 15];
        }
    }

    append_text(variant, &used,
        "\"\n"
        "    shadow = blob.dup\n"
        "    blob = nil\n"
        "    i = 0\n"
        "    while i < ");
    written = snprintf(variant + used, 16, "%u", (unsigned)data[0]);
    if (written < 0 || written >= 16) {
        free(variant);
        free(code);
        return 0;
    }
    used += (size_t)written;
    append_text(variant, &used,
        "\n"
        "      (shadow + i.to_s).hash\n"
        "      i += 1\n"
        "    end\n"
        "    GC.start\n"
        "    shadow.hash\n"
        "    v.hash\n"
        "    false\n"
        "  end\n"
        "end\n"
        "matcher = FuzzCaseMatcher.new\n"
        "case \"case subject\"\n"
        "when matcher\n"
        "  nil\n"
        "end\n"
        "case \"case subject\"\n"
        "when *[matcher]\n"
        "  nil\n"
        "end\n"
        "matcher\n");
    variant[used] = '\0';

    /* Exercise case/when dispatch before replaying the original source. */
    mrb = mrb_open();
    if (mrb) {
        mrb_value matcher = mrb_load_string(mrb, variant);
        if (!mrb->exc) {
            mrb_value subject;
            mrb_gc_protect(mrb, matcher);
            subject = mrb_str_new(mrb, (const char *)data + 1,
                                  (mrb_int)(size - 1));
            mrb_funcall_argv(mrb, matcher, MRB_OPSYM(eqq), 1, &subject);
        }
        mrb_close(mrb);
    }

    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(variant);
    free(code);
    return 0;
}