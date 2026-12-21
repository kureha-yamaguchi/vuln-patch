#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "def f(x = (begin\n";
    static const char suffix[] = "\nend)); nil; end";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = sizeof(suffix) - 1;
    char *code;
    char *wrapped;
    size_t wrapped_len;
    mrb_state *mrb;
    mrbc_context c = {0};

    if (size < 1 ||
        size > (size_t)-1 - prefix_len - suffix_len - 1) {
        return 0;
    }

    code = malloc(size + 1);
    wrapped_len = prefix_len + size + suffix_len;
    wrapped = malloc(wrapped_len + 1);
    if (!code || !wrapped) {
        free(code);
        free(wrapped);
        return 0;
    }

    memcpy(code, data, size);
    code[size] = '\0';

    memcpy(wrapped, prefix, prefix_len);
    memcpy(wrapped + prefix_len, data, size);
    memcpy(wrapped + prefix_len + size, suffix, suffix_len);
    wrapped[wrapped_len] = '\0';

    mrb = mrb_open();
    if (mrb) {
        /* Preserve the reference harness's PoC-to-API mapping first. */
        mrb_load_string(mrb, code);

        /* A failed anchor load must not mask compilation of the variant. */
        mrb->exc = NULL;
        c.no_exec = 1;
        mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, &c);

        mrb_close(mrb);
    }

    free(wrapped);
    free(code);
    return 0;
}