#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: drive the same raw (data,size) Ruby source through mrb_load_exec via
 * mrb_load_string_cxt (NUL-terminated entry, NOT yet exercised by the set),
 * with dump_result enabled so the codedump branch in mrb_load_exec walks the
 * generated irep's syms/pool arrays by index BEFORE execution. This reaches
 * the same trusted-size assumption (operand indices in-bounds for the irep
 * arrays) at a distinct site (mrb_codedump_all) and through a distinct public
 * entry point (mrb_load_string_cxt).
 */

static mrb_state *g_mrb;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* one-time init, kept alive across runs */
    if (!g_mrb) {
        g_mrb = mrb_open();
        if (!g_mrb) {
            return 0;
        }
    }
    mrb_state *mrb = g_mrb;

    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
       source. mrb_load_string_cxt calls strlen internally, so build a
       terminated copy from the raw fuzz bytes. */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        /* Flip the controlling branch: codedump walks irep->syms / irep->pool
           by operand index, exposing the same OOB-read assumption before VM
           execution. Do not clamp — let the fuzzer drive whatever irep the
           codegen emits. */
        c->dump_result = TRUE;
        c->no_exec = FALSE;

        /* NEW ROUTE: public entry mrb_load_string_cxt -> mrb_load_nstring_cxt
           -> mrb_load_exec (codedump branch + mrb_top_run -> mrb_vm_run ->
           mrb_vm_exec). */
        mrb_load_string_cxt(mrb, code, c);

        mrbc_context_free(mrb, c);
    }

    free(code);

    /* keep the interpreter state clean for the next input without tearing
       down (library still owns g_mrb) */
    mrb->exc = NULL;

    return 0;
}