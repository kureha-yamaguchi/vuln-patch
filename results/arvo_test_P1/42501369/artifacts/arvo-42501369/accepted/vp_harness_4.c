#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>
#include <mruby/irep.h>

/* mrb_load_proc is a public entry point declared in mruby/compile.h (src/load.c).
   It runs a RProc through mrb_vm_run -> mrb_vm_exec, the same region as the
   recorded crash, but reaches it via a different call chain than mrb_load_exec. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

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

    int ai = mrb_gc_arena_save(mrb);

    /* Build a compiler context that defers execution, so we can split
       parse -> codegen -> run into explicit steps and use mrb_load_proc. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->no_exec = TRUE;     /* generate code but do not auto-run */
        cxt->capture_errors = TRUE;

        struct mrb_parser_state *p =
            mrb_parse_nstring(mrb, code, size, cxt);

        if (p && p->tree && p->nerr == 0) {
            struct RProc *proc = mrb_generate_code(mrb, p);
            if (proc != NULL) {
                /* New route into mrb_vm_exec: via the public mrb_load_proc
                   entry point (src/load.c) instead of mrb_load_exec. This
                   drives the same parsed bytes through the VM along a path
                   the original crash never took. */
                mrb_load_proc(mrb, proc);
            }
        }

        if (p) {
            mrb_parser_free(p);
        }
        mrbc_context_free(mrb, cxt);
    }

    if (mrb->exc) {
        mrb->exc = NULL;
    }
    mrb_gc_arena_restore(mrb, ai);

    mrb_close(mrb);
    free(code);
    return 0;
}