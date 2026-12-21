#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdio.h>
#include <mruby/proc.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *code;
    FILE *file;
    mrb_state *mrb;
    mrbc_context *ctx;
    mrb_value compiled;

    if (size == 0 || size == (size_t)-1) {
        return 0;
    }

    /* Preserve the reference harness's NUL-terminated string mapping. */
    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    file = tmpfile();
    if (!file) {
        free(code);
        return 0;
    }
    if (fwrite(data, 1, size, file) != size) {
        fclose(file);
        free(code);
        return 0;
    }
    rewind(file);

    mrb = mrb_open();
    if (!mrb) {
        fclose(file);
        free(code);
        return 0;
    }

    /*
     * Compile through the file loader without executing there. Run the
     * resulting proc through the public top-level VM entry point instead.
     */
    ctx = mrb_calloc(mrb, 1, sizeof(*ctx));
    ctx->no_exec = 1;
    compiled = mrb_load_file_cxt(mrb, file, ctx);
    fclose(file);

    if (!mrb->exc && mrb_type(compiled) == MRB_TT_PROC) {
        struct RProc *proc = (struct RProc *)mrb_obj_ptr(compiled);
        MRB_PROC_SET_TARGET_CLASS(proc, mrb->object_class);
        (void)mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
    }

    mrbc_context_free(mrb, ctx);

    /* Retain the original PoC-to-API anchor after the distinct route. */
    mrb->exc = NULL;
    (void)mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}