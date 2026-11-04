#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H1 variant, NEW ROUTE: reach codegen (NODE_WHILE / loop_pop / dispatch_linked
 * / dispatch) through the file-based public entry points
 *   mrb_load_file_cxt  and  mrb_load_detect_file_cxt
 * which NO accepted harness calls. These both end in
 *   mrb_load_exec -> mrb_generate_code -> generate_code -> codegen
 * i.e. the same root-cause region (unchecked jump-link walk in dispatch),
 * but entered from a different public API than mrb_load_string.
 *
 * Byte-to-API mapping is preserved: the raw PoC bytes are written verbatim
 * (NUL-terminated copy) into a temp file and the parser reads exactly those
 * bytes, same as the reference harness passes them to mrb_load_string.
 *
 * Metamorphic oracle: compiling the same source twice under no_exec via two
 * different public file entry points must agree on whether codegen produced a
 * proc (undef vs. non-undef). Any correct codegen must be deterministic across
 * these equivalent compile-only paths; disagreement signals a fix that only
 * patched the symptom on one route.
 */

static mrb_state *g_mrb;

static FILE *src_to_tmpfile(const uint8_t *data, size_t size) {
    FILE *f = tmpfile();
    if (!f) return NULL;
    if (size) {
        if (fwrite(data, 1, size, f) != size) { fclose(f); return NULL; }
    }
    fflush(f);
    rewind(f);
    return f;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    if (!g_mrb) {
        g_mrb = mrb_open();
        if (!g_mrb) return 0;
    }
    mrb_state *mrb = g_mrb;

    int ai = mrb_gc_arena_save(mrb);

    /* ---- Route A: compile-only via mrb_load_file_cxt (new entry point) ---- */
    int a_ok = -1;
    {
        FILE *f = src_to_tmpfile(data, size);
        if (f) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                mrbc_filename(mrb, c, "fuzz_while.rb");
                c->no_exec = TRUE;          /* stop before VM run: isolate codegen */
                c->capture_errors = TRUE;   /* turn syntax errors into non-crashes */
                mrb_value r = mrb_load_file_cxt(mrb, f, c);
                a_ok = mrb_undef_p(r) ? 0 : 1;
                mrbc_context_free(mrb, c);
            }
            fclose(f);
        }
        mrb->exc = NULL;
    }

    mrb_gc_arena_restore(mrb, ai);

    /* ---- Route B: compile-only via mrb_load_detect_file_cxt (new entry) ---- */
    int b_ok = -1;
    {
        FILE *f = src_to_tmpfile(data, size);
        if (f) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                mrbc_filename(mrb, c, "fuzz_while.rb");
                c->no_exec = TRUE;
                c->capture_errors = TRUE;
                mrb_value r = mrb_load_detect_file_cxt(mrb, f, c);
                b_ok = mrb_undef_p(r) ? 0 : 1;
                mrbc_context_free(mrb, c);
            }
            fclose(f);
        }
        mrb->exc = NULL;
    }

    mrb_gc_arena_restore(mrb, ai);

    /* ---- Metamorphic oracle: equivalent compile-only paths must agree ---- */
    if (a_ok >= 0 && b_ok >= 0 && a_ok != b_ok) {
        /* Same Ruby source text, same compile-only mode, two public file
         * entry points that both funnel into the same codegen: one produced a
         * proc and the other did not. For plain-text source
         * mrb_load_detect_file_cxt dispatches to the identical compiler, so a
         * divergence here means codegen behaved non-deterministically for the
         * same input (e.g. a corrupted jump-link chain mishandled on one path
         * but not the other). */
        fprintf(stderr,
                "[oracle:filecompile-disagree] mrb_load_file_cxt=%d "
                "mrb_load_detect_file_cxt=%d for identical source\n",
                a_ok, b_ok);
        abort();
    }

    /* ---- Anchor: drive the same bytes through full execution so that on the
     * fixed build the while/until + loop_pop + dispatch path still runs and
     * the fuzzer can explore from here via the file route. ---- */
    {
        FILE *f = src_to_tmpfile(data, size);
        if (f) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                mrbc_filename(mrb, c, "fuzz_while.rb");
                c->capture_errors = TRUE;
                mrb_load_file_cxt(mrb, f, c);  /* compile + run */
                mrbc_context_free(mrb, c);
            }
            fclose(f);
        }
        mrb->exc = NULL;
    }

    mrb_gc_arena_restore(mrb, ai);
    return 0;
}