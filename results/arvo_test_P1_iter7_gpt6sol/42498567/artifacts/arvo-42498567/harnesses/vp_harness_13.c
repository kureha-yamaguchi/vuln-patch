#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "def f(x = (begin\n";
    static const char suffix[] = "\nend)); nil; end";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = sizeof(suffix) - 1;
    size_t wrapped_len;
    char *code, *wrapped;
    mrb_state *mrb;
    mrbc_context *c;

    if (size < 1 || size > (size_t)-1 - prefix_len - suffix_len - 1)
        return 0;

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
    if (!mrb) {
        free(wrapped);
        free(code);
        return 0;
    }

    c = mrbc_context_new(mrb);
    if (c) {
        c->no_exec = 1;

        /* Patch the optional-argument jump table around the fuzzed default. */
        mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, c);

        /* Exercise the same compiler through a separately parsed entry path. */
        mrb->exc = NULL;
        mrb_load_exec(mrb,
                      mrb_parse_nstring(mrb, wrapped, wrapped_len, c), c);

        mrbc_context_free(mrb, c);
    }

    /* Preserve the reference target's exact bytes-to-string anchor mapping. */
    mrb->exc = NULL;
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(wrapped);
    free(code);
    return 0;
}