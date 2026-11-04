#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>

/*
 * Harness aimed at the break/return unwinding paths in mrb_vm_exec.
 *
 * Route 1 (anchor): the same bytes-to-API mapping as the reference harness.
 *   The input is copied into a NUL-terminated buffer and passed to
 *   mrb_load_string, so the recorded PoC still reaches the original crash
 *   site.
 *
 * Route 2 (explore): the same source goes through mrb_load_nstring_cxt with
 *   an mrbc_context, executed twice in one interpreter state. The first run
 *   sets keep_lv. The second run then enters mrb_vm_run with
 *   stack_keep > 0, the mirb-style REPL path. This changes the register and
 *   stack layout seen by the break / return-block unwinding code.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    /* Route 1: identical to the reference harness's mapping. */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
    }

    /* Route 2: context-driven, re-entrant execution with kept locals. */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *cxt = mrbc_context_new(mrb);
            if (cxt) {
                size_t len = strlen(code);
                cxt->capture_errors = TRUE;

                /* First run: sets keep_lv = TRUE inside mrb_load_exec. */
                mrb_load_nstring_cxt(mrb, code, len, cxt);
                mrb->exc = NULL;

                /* Second run: stack_keep = slen + 1, a different VM entry. */
                mrb_load_nstring_cxt(mrb, code, len, cxt);
                mrb->exc = NULL;

                mrbc_context_free(mrb, cxt);
            }
            mrb_close(mrb);
        }
    }

    free(code);
    return 0;
}