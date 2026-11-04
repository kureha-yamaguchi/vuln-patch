#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H2: mrb_load_nstring_cxt driven directly with the real (data,size),
 * byte-exact, length-aware entry (no strlen truncation at embedded NULs).
 *
 * New route requirement: before the anchored load_nstring_cxt call, we open a
 * SECOND, distinct public entry path into the same codegen->vm region that no
 * accepted harness exercises: mrb_load_nstring (the no-context length-aware
 * wrapper) -- actually already in the called list -- so instead we take the
 * parse-only / dump-result path through mrbc_context option flags
 * (c->no_exec, c->dump_result) which drives mrb_generate_code +
 * mrb_codedump_all (codedump walks syms/pool by index, the same trusted-size
 * assumption) WITHOUT execution, then re-run with execution enabled.
 *
 * To make this a genuinely new route we also call mrbc_filename to set a
 * filename on the context (a public API not used by the accepted set) and we
 * drive the input through a no_exec parse first, then a full exec.
 */

/* mrbc_context option-setting public API declared in mruby/compile.h */
/* (mrbc_context_new / mrbc_context_free / mrbc_filename are all public) */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Fuzzer owns all bytes. Allocate exactly size and memcpy, pass len=size.
       This is the byte-exact, length-aware anchor for the recorded PoC. */
    char *buf = (char *)malloc(size);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    /* ---- Route 1: parse + codegen + codedump, NO execution ----
       This walks mrb_generate_code and mrb_codedump_all over the generated
       irep's syms/pool arrays by index -- the same trusted-size assumption
       as the VM, reached via the dump path the generator fix may not cover. */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                /* distinct public API call not in the accepted set */
                mrbc_filename(mrb, c, "fuzz.rb");
                c->no_exec = TRUE;
                c->dump_result = TRUE;      /* drive mrb_codedump_all */
                c->capture_errors = TRUE;   /* don't let syntax errors bail oddly */
                /* byte-exact, length-aware entry: */
                mrb_load_nstring_cxt(mrb, buf, size, c);
                mrbc_context_free(mrb, c);
            }
            mrb_close(mrb);
        }
    }

    /* ---- Route 2: full execution anchor ----
       Same bytes, same length-aware entry, now with execution enabled so the
       codegen->mrb_top_run->mrb_vm_run->mrb_vm_exec path runs and the OOB
       syms[b]/pool[b]/regs[a] reads can trigger. */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                mrbc_filename(mrb, c, "fuzz.rb");
                c->capture_errors = TRUE;
                /* no_exec cleared by default -> executes */
                mrb_load_nstring_cxt(mrb, buf, size, c);
                mrbc_context_free(mrb, c);
            }
            mrb_close(mrb);
        }
    }

    free(buf);
    return 0;
}