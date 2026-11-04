#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* H11: REPL-style re-entrant compilation through a persistent mrbc_context.
 *
 * Root cause under test: dispatch() walks a jump-link chain assuming every
 * pos0 is a live jump operand still inside iseq[0..pc). Peephole folding of
 * constant / foldable conditions plus gen_move's local-variable rewrites can
 * leave stale links. keep_lv makes a second compilation in the SAME context
 * share local-variable scope, which changes lv_idx/gen_move peephole decisions
 * and therefore the jump folding -- a route into codegen/dispatch that the
 * single-shot mrb_load_string harness does not exercise.
 *
 * New project functions driven here that no accepted harness calls:
 *   mrbc_context_new, mrbc_context_free (via distinct re-entrant option path),
 *   and mrb_codedump_all reached through c->dump_result in mrb_load_exec.
 */

static mrb_state *g_mrb = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    if (g_mrb == NULL) {
        g_mrb = mrb_open();
        if (g_mrb == NULL) {
            return 0;
        }
    }
    mrb_state *mrb = g_mrb;

    /* Carve one control byte that steers the re-entrant option combination,
     * then use the rest (including the control byte region) as Ruby source.
     * We do NOT re-encode the payload: the whole fuzz buffer is the source,
     * matching the reference harness's bytes->mrb_load_string mapping so the
     * recorded PoC remains a valid seed. */
    uint8_t ctl = data[0];

    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /* Anchor: first drive the PoC-mapped bytes through the plain entry point
     * exactly as the reference harness does. On the vulnerable build this
     * reaches dispatch via mrb_load_string -> ... -> codegen. */
    mrb_load_string(mrb, code);
    if (mrb->exc) {
        mrb->exc = NULL;
    }

    /* EXPLORE: re-run the SAME source through a persistent context that keeps
     * local-variable scope across loads, with a filename set and optionally
     * dump_result enabled (reaching mrb_codedump_all). The shared lv scope on
     * the second load changes the gen_move/lv_idx peephole state and the jump
     * folding, so dispatch walks a chain built under different conditions. */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        mrbc_filename(mrb, c, "repl");

        /* keep_lv: subsequent loads in this context share lv scope. */
        c->keep_lv = TRUE;

        /* dump_result drives mrb_codedump_all over the generated proc,
         * walking the same jump operands dispatch wrote. */
        if (ctl & 0x01) {
            c->dump_result = TRUE;
        }
        /* no_exec optionally stops before mrb_top_run, isolating codegen. */
        if (ctl & 0x02) {
            c->no_exec = TRUE;
        }

        /* First re-entrant compilation establishes lv scope. */
        mrb_load_nstring_cxt(mrb, code, size, c);
        if (mrb->exc) {
            mrb->exc = NULL;
        }

        /* Second compilation in the same context: keep_lv now makes codegen
         * see the local-variable scope from the first load, altering
         * lv_idx-driven gen_move peepholes and the constant-condition folding
         * that corrupts the dispatch jump-link chain. This is the distinct
         * path into dispatch for H11. */
        mrb_load_nstring_cxt(mrb, code, size, c);
        if (mrb->exc) {
            mrb->exc = NULL;
        }

        /* A third pass with dump enabled walks any jump operands again. */
        if (!(ctl & 0x04)) {
            c->dump_result = TRUE;
            c->no_exec = FALSE;
            mrb_load_nstring_cxt(mrb, code, size, c);
            if (mrb->exc) {
                mrb->exc = NULL;
            }
        }

        mrbc_context_free(mrb, c);
    }

    free(code);

    /* Keep the shared mrb_state across inputs for speed, but periodically
     * reset it so accumulated heap state cannot mask or wedge the fuzzer. */
    if ((ctl & 0xF8) == 0xF8) {
        mrb_close(mrb);
        g_mrb = NULL;
    }

    return 0;
}