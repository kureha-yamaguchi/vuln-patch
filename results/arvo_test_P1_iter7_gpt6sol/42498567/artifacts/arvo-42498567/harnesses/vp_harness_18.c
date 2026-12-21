#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "begin\n";
    static const char suffix[] = "\nensure\nnil\nend";
    char *code;
    mrb_state *mrb;

    if (size < 1 || size == (size_t)-1) {
        return 0;
    }

    /* Keep the recorded PoC intact for the reference harness's entry point. */
    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /*
     * Compile a separate, ensure-protected version first. The first source
     * byte controls additional body length without being removed from the
     * source supplied to either loader.
     */
    {
        mrb_state *variant = mrb_open();
        if (variant) {
            mrbc_context *c = mrbc_context_new(variant);
            size_t extra = data[0];
            size_t prefix_len = sizeof(prefix) - 1;
            size_t suffix_len = sizeof(suffix) - 1;

            if (c && size <= (size_t)-1 - prefix_len - suffix_len - extra * 4 - 1) {
                size_t len = prefix_len + size + extra * 4 + suffix_len;
                char *wrapped = malloc(len + 1);

                if (wrapped) {
                    size_t pos = 0;
                    size_t i;

                    memcpy(wrapped + pos, prefix, prefix_len);
                    pos += prefix_len;
                    memcpy(wrapped + pos, data, size);
                    pos += size;
                    for (i = 0; i < extra; ++i) {
                        memcpy(wrapped + pos, "\nnil", 4);
                        pos += 4;
                    }
                    memcpy(wrapped + pos, suffix, suffix_len);
                    pos += suffix_len;
                    wrapped[pos] = '\0';

                    c->no_exec = TRUE;
                    mrb_load_nstring_cxt(variant, wrapped, pos, c);
                    free(wrapped);
                }
            }
            if (c) {
                mrbc_context_free(variant, c);
            }
            mrb_close(variant);
        }
    }

    /* Match the reference harness's PoC bytes-to-API mapping exactly. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}