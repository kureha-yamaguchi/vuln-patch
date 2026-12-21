#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *code;
    FILE *file;
    mrb_state *mrb;

    if (size == 0 || size == (size_t)-1) {
        return 0;
    }

    /* Preserve the reference harness's bytes-to-string mapping. */
    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /* Exercise the file-loading route first, with unchanged source bytes. */
    file = tmpfile();
    if (file) {
        if (fwrite(data, 1, size, file) == size &&
            fseek(file, 0, SEEK_SET) == 0) {
            mrb = mrb_open();
            if (mrb) {
                mrb_load_file_cxt(mrb, file, NULL);
                mrb_close(mrb);
            }
        }
        fclose(file);
    }

    /* Use a fresh interpreter so file-load errors cannot mask the anchor. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(code);
    return 0;
}