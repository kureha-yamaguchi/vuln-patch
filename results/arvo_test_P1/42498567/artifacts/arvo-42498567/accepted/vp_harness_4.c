#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: instead of mrb_load_string (generic path), split parsing and
 * code generation explicitly through mrb_parse_nstring + mrb_load_exec
 * with a compile context in capture_errors / no_exec mode.  This drives
 * the same source bytes into mrb_generate_code -> codegen -> dispatch
 * (jump-link patching) without running the VM.  If the input survives,
 * the same bytes are compiled a second time through the file-detection
 * entry point (mrb_load_detect_file_cxt) over an in-memory FILE*.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code); /* same mapping as the reference harness */

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* 1) explicit parse + load_exec with no_exec / capture_errors */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        c->capture_errors = TRUE;
        c->no_exec = TRUE;
        mrbc_filename(mrb, c, "fuzz.rb");
        struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, len, c);
        if (p) {
            /* codegen (mrb_generate_code -> dispatch...) happens here */
            (void)mrb_load_exec(mrb, p, c);
        }
        mrb->exc = NULL;
        mrbc_context_free(mrb, c);
    }

    /* 2) same bytes through the file-detection loader, still no_exec */
    FILE *fp = fmemopen(code, len, "rb");
    if (fp) {
        mrbc_context *c2 = mrbc_context_new(mrb);
        if (c2) {
            c2->capture_errors = TRUE;
            c2->no_exec = TRUE;
            mrbc_filename(mrb, c2, "fuzz_detect.rb");
            (void)mrb_load_detect_file_cxt(mrb, fp, c2);
            mrb->exc = NULL;
            mrbc_context_free(mrb, c2);
        }
        fclose(fp);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}