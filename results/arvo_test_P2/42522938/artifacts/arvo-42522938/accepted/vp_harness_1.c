#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Sibling-bug harness for the mrb_env_unshare write-barrier fix.
 *
 * Root cause: an env object whose stack is reallocated / closed is not
 * write-barriered, leaving stale (freed) references reachable from the GC.
 * The original PoC reached the dangling string through the hash-key path
 * (obj_hash_code -> mrb_str_hash -> mrb_byte_hash_step) during an
 * incremental sweep.
 *
 * Direct route: drive the parser/VM through mrb_load_string, exactly like
 * the reference harness so the recorded PoC remains a valid seed. We then
 * EXPLORE by re-running the same parsed program a second time in the same
 * mrb_state, keeping the heap populated and the incremental GC mid-flight,
 * which exercises mrb_env_unshare / sweep interactions along a path the
 * generic single-shot harness never takes.
 */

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

    /* Nudge the incremental GC so sweep/alloc interleave with env unshare,
       the exact situation the patched code guards. */
    mrb_full_gc(mrb);

    /* First execution: the anchor path — same bytes-to-API mapping as the
       reference harness, so the recorded PoC drives it straight in. */
    mrb_load_string(mrb, code);

    /* Clear any pending exception so the second drive is not short-circuited. */
    mrb->exc = NULL;

    /* Explore: re-enter the VM on the same heap/context. Repeated execution
       keeps closed envs and their (possibly reallocated) stacks live across
       more GC cycles, widening coverage of the mrb_env_unshare region. */
    mrb_load_string(mrb, code);

    mrb->exc = NULL;

    /* Force a collection to sweep anything the second run freed, surfacing
       any missing write barrier as a use-after-free during the sweep. */
    mrb_full_gc(mrb);

    mrb_close(mrb);
    free(code);
    return 0;
}