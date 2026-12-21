#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *code;
    FILE *file;
    mrb_state *mrb;
    mrbc_context *context;

    if (size < 1 || size == (size_t)-1) {
        return 0;
    }

    /* Preserve the reference harness's byte-to-string mapping for the anchor. */
    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /* Exercise source-file parsing and execution before the known crash path. */
    file = tmpfile();
    if (file) {
        if (fwrite(data, 1, size, file) == size && fseek(file, 0, SEEK_SET) == 0) {
            mrb = mrb_open();
            if (mrb) {
                context = mrbc_context_new(mrb);
                if (context) {
                    context->keep_lv = TRUE;
                    mrb_load_file_cxt(mrb, file, context);
                    mrbc_context_free(mrb, context);
                }
                mrb_close(mrb);
            }
        }
        fclose(file);
    }

    /* Run the original string entry point in a fresh interpreter. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(code);
    return 0;
}