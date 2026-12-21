#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *code;
    mrb_state *mrb;
    mrbc_context *cxt;
    parser_state *parser;

    if (size == 0 || size == (size_t)-1) return 0;

    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->no_exec = TRUE;

        /* Compile the full-length source through the direct parser/codegen route. */
        parser = mrb_parse_nstring(mrb, code, size, cxt);
        if (parser) {
            if (parser->tree && !parser->nerr) {
                (void)mrb_generate_code(mrb, parser);
            }
            mrb_parser_free(parser);
        }

        mrb->exc = NULL;
        /* Unlike mrb_load_string, this also parses bytes after an embedded NUL. */
        (void)mrb_load_nstring_cxt(mrb, code, size, cxt);
        mrbc_context_free(mrb, cxt);
    }

    mrb->exc = NULL;
    /* Preserve the reference harness's NUL-terminated PoC mapping. */
    (void)mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}