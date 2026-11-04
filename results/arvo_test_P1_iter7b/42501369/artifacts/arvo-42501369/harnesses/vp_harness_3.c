#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H4: mrb_vm_run.
 *
 * Route: public mrb_load_nstring (NOT mrb_load_string / _cxt, which no
 * accepted harness uses) -> mrb_load_exec -> mrb_top_run -> mrb_vm_run
 * -> mrb_vm_exec.
 *
 * mrb_load_nstring is a region entry point ("not yet exercised") and uses
 * the length-aware parser, so embedded NULs in the 210699-byte PoC are not
 * truncated (unlike mrb_load_string's strlen path). The full buffer reaches
 * codegen, producing an irep whose nregs may under-report the register index
 * 'a' that mrb_vm_exec dereferences off the stack mrb_vm_run extended.
 *
 * The root-cause site here is mrb_vm_run's nregs sizing: it trusts
 * irep->nregs to bound the regs[a] accesses in mrb_vm_exec. We drive the
 * full fuzz bytes directly into the length-aware loader so the generator
 * can emit deeply-nested expressions that stress register allocation, and
 * let mutation vary nregs vs. operand 'a'.
 *
 * Carved control: the first byte selects whether to drive mrb_load_nstring
 * (no context) or mrb_load_nstring_cxt with no_exec cleared explicitly, so
 * the fuzzer can traverse both the no-context and context code paths into
 * the same vm_run sizing site. We do NOT clamp the payload.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* carve a 1-byte mode selector; the rest is the raw Ruby source */
    uint8_t mode = data[0];
    const uint8_t *src = data + 1;
    size_t srclen = size - 1;

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* length-aware entry: feed the full buffer, embedded NULs included,
       so the parser/codegen see every byte (no strlen truncation). */
    char *buf = (char *)malloc(srclen);
    if (!buf) {
        mrb_close(mrb);
        return 0;
    }
    memcpy(buf, src, srclen);

    if (mode & 1) {
        /* route A: new public entry point mrb_load_nstring (no context) */
        mrb_load_nstring(mrb, buf, srclen);
    } else {
        /* route B: context with no_exec explicitly cleared so execution
           still flows through mrb_vm_run's stack-sizing site */
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            c->no_exec = 0;
            mrb_load_nstring_cxt(mrb, buf, srclen, c);
            mrbc_context_free(mrb, c);
        } else {
            mrb_load_nstring(mrb, buf, srclen);
        }
    }

    free(buf);
    mrb_close(mrb);
    return 0;
}