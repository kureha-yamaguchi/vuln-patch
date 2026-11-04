#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: file-based loader (mrb_load_file_cxt) with a persistent mrbc_context.
 * The first run goes through mrb_load_file_cxt -> mrb_load_exec -> mrb_top_run
 * -> mrb_vm_run -> mrb_vm_exec with stack_keep = 0. That run sets
 * cxt->keep_lv = TRUE.
 *
 * The same bytes are then re-executed on the SAME state with the SAME context.
 * mrb_load_exec now passes stack_keep = slen + 1, so mrb_vm_run/mrb_vm_exec
 * run on a kept stack with captured locals. This is a different shape of the
 * region than the reference harness ever produces.
 *
 * The bytes-to-source mapping matches the reference harness: the source ends
 * at the first NUL byte, exactly like strlen() in mrb_load_string.
 */

static FILE *open_mem(const char *buf, size_t len) {
    FILE *f = tmpfile();
    if (!f) return NULL;
    if (len && fwrite(buf, 1, len, f) != len) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    return f;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    size_t len = strlen(code); /* same effective input as mrb_load_string */

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "fuzz.rb");

        /* New route: the file loader drives the parser through the FILE path. */
        FILE *f = open_mem(code, len);
        if (f) {
            int ai = mrb_gc_arena_save(mrb);
            mrb_load_file_cxt(mrb, f, cxt);
            mrb_gc_arena_restore(mrb, ai);
            fclose(f);
        }
        mrb->exc = NULL;

        /*
         * Re-entrant use: keep_lv is now TRUE, so this run uses
         * stack_keep = slen + 1 on the same VM stack.
         */
        {
            int ai = mrb_gc_arena_save(mrb);
            mrb_load_nstring_cxt(mrb, code, len, cxt);
            mrb_gc_arena_restore(mrb, ai);
        }
        mrb->exc = NULL;

        mrbc_context_free(mrb, cxt);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}