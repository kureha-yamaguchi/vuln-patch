#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size == (size_t)-1) {
        return 0;
    }

    /* Preserve the reference harness's exact bytes-to-string mapping. */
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

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->no_exec = TRUE;
        mrb_value compiled = mrb_load_string_cxt(mrb, code, cxt);

        if (!mrb->exc && mrb_type(compiled) == MRB_TT_PROC) {
            mrb_vm_run(mrb, (struct RProc *)mrb_ptr(compiled),
                       mrb_top_self(mrb), 0);
        }

        mrbc_context_free(mrb, cxt);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}