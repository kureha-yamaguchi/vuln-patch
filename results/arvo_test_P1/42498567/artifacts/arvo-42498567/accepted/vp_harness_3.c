#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: drive the same NUL-terminated source (identical bytes->string mapping
 * as the reference harness) through the FILE*-based loader
 * (mrb_load_file_cxt -> mrb_load_exec -> mrb_generate_code -> codegen ->
 * dispatch/dispatch_linked) with a compile-only context, then through
 * mrb_load_string_cxt with an executing, lv-keeping context.
 * The FILE route uses the parser's file-reading lexer path, which no
 * accepted harness exercises.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code);

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* 1) Compile-only through the FILE* loader. */
    if (len > 0) {
        FILE *fp = fmemopen(code, len, "r");
        if (fp) {
            mrbc_context *c1 = mrbc_context_new(mrb);
            if (c1) {
                c1->no_exec = TRUE;
                c1->capture_errors = TRUE;
                mrb_load_file_cxt(mrb, fp, c1);
                mrb->exc = NULL;
                mrbc_context_free(mrb, c1);
            }
            fclose(fp);
        }
    }

    /* 2) Same source via the string-with-context loader, executing and
     *    keeping local variables across a second compile (re-entrant use). */
    {
        mrbc_context *c2 = mrbc_context_new(mrb);
        if (c2) {
            c2->capture_errors = TRUE;
            mrb_load_string_cxt(mrb, code, c2);
            mrb->exc = NULL;
            /* second pass: keep_lv now TRUE, compiles with outer locals */
            c2->no_exec = TRUE;
            mrb_load_string_cxt(mrb, code, c2);
            mrb->exc = NULL;
            mrbc_context_free(mrb, c2);
        }
    }

    mrb_close(mrb);
    free(code);
    return 0;
}