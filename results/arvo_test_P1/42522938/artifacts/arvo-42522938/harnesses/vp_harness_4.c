#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: instead of mrb_load_string (parse+codegen+run bundled inside
 * mrb_load_exec), split the pipeline and drive the same source bytes through
 * mrb_parse_nstring -> mrb_generate_code -> mrb_top_run directly.
 * Then perform a GC and re-run the generated proc a second time on the same
 * state. The re-run exercises re-entrant VM use with the heap shaped by the
 * first run's garbage (strings freed by incremental sweep), which is the
 * condition behind the stale-string hashing in mrb_str_hash ->
 * mrb_byte_hash_step.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    mrbc_context *ctx = mrbc_context_new(mrb);

    /* same bytes, same length semantics as mrb_load_string (strlen) */
    size_t len = strlen(code);
    struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, len, ctx);
    if (p) {
        if (p->tree && p->nerr == 0) {
            struct RProc *proc = mrb_generate_code(mrb, p);
            mrb_parser_free(p);
            p = NULL;
            if (proc) {
                MRB_PROC_SET_TARGET_CLASS(proc, mrb->object_class);
                int ai = mrb_gc_arena_save(mrb);
                mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
                mrb->exc = NULL;
                mrb_gc_arena_restore(mrb, ai);

                /* Collect the garbage the first run produced, then re-enter
                 * the VM on the same proc: hashes computed over strings that
                 * survived (or should have survived) the sweep are re-checked. */
                mrb_full_gc(mrb);
                ai = mrb_gc_arena_save(mrb);
                mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
                mrb->exc = NULL;
                mrb_gc_arena_restore(mrb, ai);
            }
        }
        if (p) mrb_parser_free(p);
    }

    if (ctx) mrbc_context_free(mrb, ctx);
    mrb_close(mrb);
    free(code);
    return 0;
}