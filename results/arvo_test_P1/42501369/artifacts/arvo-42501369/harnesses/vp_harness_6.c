#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <mruby/irep.h>

/* Route into the touched region (mrb_vm_exec via mrb_top_run) that the
 * accepted harnesses do not take:
 *   parse -> mrb_generate_code (no_exec) -> mrb_top_run -> mrb_vm_run -> mrb_vm_exec
 *
 * The root cause is the VM reading symbol / pool / iseq data that was sized
 * during compilation (sym_intern / mrb_intern). By compiling with no_exec and
 * then invoking the compiled proc ourselves through mrb_top_run, we drive the
 * same bytes through the same VM dispatch along a distinct call path, letting
 * the fuzzer explore the sibling of the known overflow.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Copy the raw bytes exactly as the reference harness does: NUL-terminate,
     * no re-encoding, no length prefix. This keeps the recorded PoC a valid
     * seed for this harness. */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (!cxt) {
        mrb_close(mrb);
        free(code);
        return 0;
    }

    /* Compile without executing so we can obtain the RProc and run it ourselves
     * through the uncovered mrb_top_run entry. */
    cxt->no_exec = TRUE;
    mrbc_filename(mrb, cxt, "fuzz");

    struct mrb_parser_state *p = mrb_parse_nstring(mrb, code, size, cxt);
    if (p && p->tree && p->nerr == 0) {
        struct RProc *proc = mrb_generate_code(mrb, p);
        mrb_parser_free(p);
        p = NULL;

        if (proc != NULL) {
            MRB_PROC_SET_TARGET_CLASS(proc, mrb->object_class);

            int ai = mrb_gc_arena_save(mrb);

            /* Drive the compiled bytecode through the NEW route:
             * mrb_top_run -> mrb_vm_run -> mrb_vm_exec. This is where the
             * known heap-buffer-overflow READ lives (syms[]/pool[] access). */
            mrb_value self = mrb_top_self(mrb);
            mrb_value r1 = mrb_top_run(mrb, proc, self, 0);
            (void)r1;

            /* Clear any raised exception, then re-run the SAME proc a second
             * time. Re-entrant execution of an already-run proc exercises the
             * VM's assumptions about stack / symbol table state along a path
             * the single-shot mrb_load_string route never reaches. */
            mrb->exc = NULL;
            mrb_gc_arena_restore(mrb, ai);

            mrb_value r2 = mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
            (void)r2;

            mrb->exc = NULL;
            mrb_gc_arena_restore(mrb, ai);
        }
    }

    if (p) {
        mrb_parser_free(p);
    }

    mrbc_context_free(mrb, cxt);
    mrb_close(mrb);
    free(code);
    return 0;
}