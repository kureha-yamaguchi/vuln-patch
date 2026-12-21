#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "while false\n";
    static const char suffix[] = "\nend";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = sizeof(suffix) - 1;
    size_t wrapped_len;
    char *code;
    char *wrapped;
    mrb_state *mrb;
    mrbc_context *c;

    if (size < 1 || size > (size_t)-1 - prefix_len - suffix_len - 1)
        return 0;

    wrapped_len = prefix_len + size + suffix_len;
    code = malloc(size + 1);
    wrapped = malloc(wrapped_len + 1);
    if (!code || !wrapped) {
        free(code);
        free(wrapped);
        return 0;
    }

    /* Preserve the reference harness's mapping for the anchored call. */
    memcpy(code, data, size);
    code[size] = '\0';

    /* The entire fuzz input controls the compiled while-loop body. */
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

        /* Compile the loop without executing it, including bytes after NUL. */
        (void)mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, c);

        /* Exercise the same loop through the string-context entry point. */
        mrb->exc = NULL;
        (void)mrb_load_string_cxt(mrb, wrapped, c);
        mrbc_context_free(mrb, c);
    }

    mrb->exc = NULL;
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(wrapped);
    free(code);
    return 0;
}