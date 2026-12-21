#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size == (size_t)-1) {
        return 0;
    }

    char *code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (mrb) {
        /* Run the explicit-length path first, including bytes after any NUL. */
        mrb_load_nstring_cxt(mrb, code, size, NULL);

        /* Preserve the reference harness's strlen-based input path. */
        mrb->exc = NULL;
        mrb_load_string(mrb, code);

        mrb_close(mrb);
    }

    free(code);
    return 0;
}