#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *code;
    mrb_state *variant;
    mrb_state *anchor;
    mrbc_context *context;

    if (size == 0 || size == (size_t)-1) {
        return 0;
    }

    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /* Exercise explicit-length loading first, with a compiler context. */
    variant = mrb_open();
    if (variant) {
        context = mrbc_context_new(variant);
        if (context) {
            mrb_load_nstring_cxt(variant, (const char *)data, size, context);
            mrbc_context_free(variant, context);
        }
        mrb_close(variant);
    }

    /* Preserve the reference harness's raw-byte, NUL-terminated route. */
    anchor = mrb_open();
    if (anchor) {
        mrb_load_string(anchor, code);
        mrb_close(anchor);
    }

    free(code);
    return 0;
}