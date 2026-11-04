#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>

/*
 * Root-cause probe for the dispatch()/dispatch_linked() heap over-read in
 * mruby's code generator (codegen.c).
 *
 * Route 1 (codegen only): parse the same NUL-terminated string that
 *   mrb_load_string would parse, then call mrb_generate_code directly. This
 *   reaches codegen -> dispatch_linked -> dispatch without running the
 *   resulting bytecode, so the fuzzer spends its time in the code generator.
 * Route 2 (anchor): the reference path, mrb_load_string on the same buffer.
 *   Keeps the recorded PoC valid as a seed.
 * Route 3 (length-based): only when the input has an embedded NUL, which
 *   makes it differ from the strlen view. Feeds the full buffer through
 *   mrb_load_nstring, so code after the NUL also reaches codegen.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t slen = strlen(code);

    /* Route 1: parse + generate code, no execution. */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, slen, NULL);
            if (p) {
                if (p->tree && p->nerr == 0) {
                    (void)mrb_generate_code(mrb, p);
                }
                mrb_parser_free(p);
            }
            mrb_close(mrb);
        }
    }

    /* Route 2: the reference harness's mapping (anchor for the PoC). */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
    }

    /* Route 3: length-based load when embedded NULs make it differ. */
    if (slen != size) {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_nstring(mrb, code, size);
            mrb_close(mrb);
        }
    }

    free(code);
    return 0;
}