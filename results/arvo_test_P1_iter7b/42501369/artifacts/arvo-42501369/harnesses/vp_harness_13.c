#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: drive the same raw Ruby source bytes through mrb_load_nstring_cxt with
 * a mrbc_context whose dump_result flag is set, so mrb_load_exec also runs
 * mrb_codedump_all(mrb, proc) BEFORE mrb_top_run executes the irep.
 *
 * mrb_codedump_all walks irep->syms / irep->pool by the same operand indices
 * (a,b,c) that mrb_vm_exec dereferences.  If codegen/parser mishandling
 * produces an irep whose operands index past the allocated syms/pool arrays,
 * the OOB read is reachable from the codedump path (a distinct fix site) in
 * addition to the VM execution path.
 *
 * NEW ROUTE vs. accepted set:
 *   - sets c->dump_result = TRUE (codedump branch of mrb_load_exec),
 *   - also exercises c->no_exec = TRUE in a second pass so codegen->codedump
 *     runs WITHOUT execution, isolating the codedump traversal of the bad irep.
 *
 * Anchor preserved: raw (data,size) bytes handed to the length-aware loader,
 * no strlen truncation, no re-encoding, so the recorded PoC remains valid.
 */

static mrb_state *g_mrb;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    if (!g_mrb) {
        g_mrb = mrb_open();
        if (!g_mrb) {
            return 0;
        }
    }
    mrb_state *mrb = g_mrb;

    /* Carve one control byte to steer which context-flag combination the
       loader sees, then feed the FULL remaining buffer as the source so the
       parser gets every byte (including embedded NULs). */
    uint8_t ctl = data[0];
    const char *src = (const char *)data + 1;
    size_t srclen = size - 1;

    /* Pass 1: dump_result enabled -> mrb_load_exec runs mrb_codedump_all on
       the generated irep, then (unless no_exec) also executes it. This walks
       the same syms[]/pool[] arrays by operand index as mrb_vm_exec. */
    {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            c->dump_result = TRUE;
            /* Let the fuzzer toggle whether execution also happens: when
               no_exec is set the codedump traversal is isolated (crash, if any,
               comes purely from the codedump path over the malformed irep). */
            if (ctl & 0x01) {
                c->no_exec = TRUE;
            }
            if (ctl & 0x02) {
                c->capture_errors = TRUE;
            }
            mrb_load_nstring_cxt(mrb, src, srclen, c);
            mrbc_context_free(mrb, c);
        }
        if (mrb->exc) {
            mrb->exc = NULL;
        }
    }

    /* Pass 2: a clean codedump-only run of the same bytes, forcing both
       dump_result and no_exec so mrb_generate_code -> mrb_codedump_all runs
       and the irep is never executed. This drives the codedump route over the
       same operand arrays independently of the VM route. */
    {
        mrbc_context *c2 = mrbc_context_new(mrb);
        if (c2) {
            c2->dump_result = TRUE;
            c2->no_exec = TRUE;
            mrb_load_nstring_cxt(mrb, src, srclen, c2);
            mrbc_context_free(mrb, c2);
        }
        if (mrb->exc) {
            mrb->exc = NULL;
        }
    }

    return 0;
}