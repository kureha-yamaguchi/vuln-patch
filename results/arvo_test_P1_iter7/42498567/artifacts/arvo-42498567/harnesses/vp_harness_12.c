#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>

/*
 * H8 harness: inflate the fuzz body inside a huge while/if wrapper so the
 * generated iseq is large (~32KiB), pushing jump offsets toward INT16_MAX and
 * driving the unchecked chain walk in dispatch()/dispatch_linked() through a
 * giant conditional body.
 *
 * NEW ROUTE: instead of mrb_load_string (used by the reference/accepted set),
 * this harness drives the SAME bytes through the compile-only path:
 *   mrbc_context with no_exec = TRUE  ->  mrb_load_nstring_cxt returns the
 *   compiled RProc (mrb_obj_value(proc)).  This exercises mrb_generate_code
 *   and the full codegen/dispatch region but stops before mrb_top_run, so the
 *   codegen chain walk is reached via the dump_result / no_exec option path
 *   that the accepted harnesses do not use.  We additionally request
 *   dump_result so mrb_codedump_all runs over the produced irep.
 *
 * The leading byte controls the wrapper repeat count N (0..255) so libFuzzer
 * can vary the inflation factor; the rest of the bytes are the Ruby body,
 * spliced verbatim (NUL-terminated) exactly as the reference harness maps
 * bytes to source text.
 */

static mrb_state *g_mrb = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    if (g_mrb == NULL) {
        g_mrb = mrb_open();
        if (g_mrb == NULL) {
            return 0;
        }
    }

    /* Carve the inflation count from the first byte; give libFuzzer the full
       range so it can drive the iseq size across the realloc / INT16_MAX
       boundary that the chain walk assumes stays in bounds. */
    unsigned int reps = (unsigned int)data[0];
    if (reps == 0) reps = 1;
    /* cap wrapper repeats so per-input work stays fast while still able to
       inflate generated code into the tens of KiB range */
    if (reps > 200) reps = 200;

    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Build:  while 1 ;  <body> \n <body> ... \n ;  end \n
       A constant loop condition (`while 1`) is exactly the peephole/foldable
       condition described in the root cause; repeating the body inflates the
       loop body so chain links recorded earlier can end up at/after pc. */
    const char *pre = "while 1\n";
    const char *sep = "\n";
    const char *post = "\nend\n";

    size_t pre_len = strlen(pre);
    size_t sep_len = strlen(sep);
    size_t post_len = strlen(post);

    /* Total size: pre + reps*(body + sep) + post + NUL */
    size_t total = pre_len + post_len + 1;
    size_t per = body_len + sep_len;
    /* overflow / excessive size guard */
    if (per != 0 && reps > (size_t)(16 * 1024 * 1024) / per) {
        reps = (unsigned int)((size_t)(16 * 1024 * 1024) / per);
        if (reps == 0) reps = 1;
    }
    total += (size_t)reps * per;

    char *code = (char *)malloc(total);
    if (code == NULL) {
        return 0;
    }

    size_t off = 0;
    memcpy(code + off, pre, pre_len); off += pre_len;
    for (unsigned int i = 0; i < reps; i++) {
        if (body_len) {
            memcpy(code + off, body, body_len);
            off += body_len;
        }
        memcpy(code + off, sep, sep_len);
        off += sep_len;
    }
    memcpy(code + off, post, post_len); off += post_len;
    code[off] = '\0';

    /* NEW ROUTE: compile-only context path (no_exec + dump_result). */
    mrbc_context *cxt = mrbc_context_new(g_mrb);
    if (cxt != NULL) {
        mrbc_filename(g_mrb, cxt, "h8_inflate");
        cxt->no_exec = TRUE;      /* stop after mrb_generate_code -> codegen */
        cxt->dump_result = TRUE;  /* run mrb_codedump_all over produced irep */
        cxt->capture_errors = TRUE;

        /* Same byte->string mapping as the reference harness (NUL-terminated
           copy), but routed through mrb_load_nstring_cxt with our context. */
        (void)mrb_load_nstring_cxt(g_mrb, code, off, cxt);

        mrbc_context_free(g_mrb, cxt);
    }

    g_mrb->exc = NULL;
    free(code);
    return 0;
}