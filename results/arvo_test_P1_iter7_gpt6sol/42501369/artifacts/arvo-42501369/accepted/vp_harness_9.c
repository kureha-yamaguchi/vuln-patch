#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size == (size_t)-1) {
        return 0;
    }

    char *code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Exercise the separate explicit-length entry point first. Both calls
       pass the original bytes and length, including any embedded NULs. */
    mrb_load_nstring(mrb, code, size);
    mrb->exc = NULL;
    mrb_load_nstring_cxt(mrb, code, size, NULL);
    mrb->exc = NULL;

    /* Preserve the reference harness's strlen-based PoC mapping. */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}