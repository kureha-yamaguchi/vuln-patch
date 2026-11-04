#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * H1 harness: drive mrb_vm_exec through a route the reference harness never
 * takes. The bytes are split into the explicit stages that mrb_load_string
 * otherwise performs internally:
 *   mrb_parse_string -> mrb_generate_code -> mrb_top_run
 * mrb_top_run then calls mrb_vm_run, which calls mrb_vm_exec.
 * The irep produced by codegen therefore reaches the operand-indexed opcodes
 * (syms[b], pool[b], regs[a]) from a harness-owned entry. After that, the
 * same bytes go through the original anchor, mrb_load_string, on the same
 * state. This second pass is re-entrant use with globals, ivars, consts and
 * symbols already populated bythe first pass, so the symbol/pool tables of
 * the second parse are seeded differently than a cold parse would be, and a
 * different operand-indexed opcode can be executed.
 *
 * None of the earlier harnesses call mrb_parse_string, mrb_generate_code (as
 * a direct source of a RProc fed to mrb_top_run) or mrb_top_run from the
 * harness, so this opens a new route into mrb_vm_exec.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* NUL-terminated copy, exactly like the reference mapping. */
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

    /* ---- Route A: explicit parse -> generate -> top_run ----
     * This drives the generated irep through mrb_top_run -> mrb_vm_run ->
     * mrb_vm_exec from the harness, a path no accepted harness takes. */
    {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            /* Use the length-aware parser so embedded NULs in the PoC do not
             * truncate the source. */
            struct mrb_parser_state *p =
                mrb_parse_nstring(mrb, code, (size_t)size, c);
            if (p) {
                if (p->tree && p->nerr == 0) {
                    struct RProc *proc = mrb_generate_code(mrb, p);
                    /* mrb_generate_code consumes/keeps the tree; free parser. */
                    mrb_parser_free(p);
                    if (proc) {
                        /* Reach mrb_vm_exec via the common VM driver. */
                        mrb_top_run(mrb, proc, mrb_top_self(mrb), 0);
                    }
                } else {
                    mrb_parser_free(p);
                }
            }
            mrbc_context_free(mrb, c);
        }
        /* Clear any pending exception so the second pass runs cleanly. */
        mrb->exc = NULL;
    }

    /* ---- Route B: original anchor, now re-entrant ----
     * The symbol/global/ivar/const tables are warm from Route A, so the
     * second parse interns against a populated symbol table; the irep it
     * generates can index a different point of syms/pool/regs. */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}