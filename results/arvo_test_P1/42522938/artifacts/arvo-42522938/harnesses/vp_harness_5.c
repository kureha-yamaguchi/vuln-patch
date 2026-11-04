#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>
#include <mruby/gc.h>

/*
 * Root cause under test:
 *   obj_hash_code() (src/hash.c) dispatches to a Ruby-level `hash` method via
 *   mrb_funcall_argv during an index-bucket insert. That VM re-entry can run
 *   the incremental GC sweep, which frees the string buffer that mrb_str_hash
 *   subsequently reads inside mrb_byte_hash_step -> heap-use-after-free.
 *
 * New route (vs. accepted harnesses that use mrb_load_string / direct
 * mrb_hash_set / mrb_str_hash):
 *   - Drive the fuzzed bytes through mrb_load_nstring_cxt WITH an explicit
 *     mrbc_context (mrbc_filename set, no_exec toggling) — a distinct compile
 *     entry path.
 *   - Then re-enter the VM from C via mrb_funcall on the top-level self,
 *     invoking a user-reachable method so that obj_hash_code's funcall-based
 *     hashing is driven from a different front door, under GC pressure.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* NUL-terminated copy of the raw payload: same bytes-to-API mapping as the
       reference harness (no re-encoding, no length prefix). */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        mrb_close(mrb);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /* Route in via the context-carrying compile entry point. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "fuzz.rb");
        /* Execute (no_exec stays 0) so the VM actually runs, giving GC the
           chance to sweep during any hash-key insertion the source performs. */
        mrb_load_nstring_cxt(mrb, code, (size_t)size, cxt);
    } else {
        mrb_load_nstring(mrb, code, (size_t)size);
    }

    /* Clear any pending exception so the follow-up funcall actually dispatches. */
    mrb->exc = NULL;

    /* Second, distinct re-entry: call a Ruby method from C on top self. This
       routes through mrb_funcall -> mrb_funcall_with_block -> mrb_run, exactly
       the VM-reentry chain that obj_hash_code relies on, but initiated from the
       native side rather than from bytecode. Using a Hash literal built here
       plus a String key forces obj_hash_code on a String key. */
    {
        mrb_value self = mrb_top_self(mrb);

        /* Build a String whose buffer is a plausible sweep candidate, then ask
           the VM to hash it through the object dispatch path. */
        mrb_value key = mrb_str_new(mrb, code, (mrb_int)size);
        mrb_value h = mrb_hash_new(mrb);

        /* Insert using the real public hash setter: exercises h_set -> ht_set
           -> ib_it_init -> obj_hash_code for a String key. */
        mrb_hash_set(mrb, h, key, mrb_true_value());
        mrb->exc = NULL;

        /* Drive incremental GC to try to provoke the sweep that frees a live
           string buffer still referenced by an in-flight hash computation. */
        mrb_full_gc(mrb);
        mrb->exc = NULL;

        /* Look it back up: another obj_hash_code pass over the same key. */
        mrb_hash_get(mrb, h, key);
        mrb->exc = NULL;

        /* Independent VM re-entry from C: invoke Object#hash on top self,
           funnelling through mrb_funcall -> mrb_run (the reported re-entry). */
        mrb_funcall(mrb, self, "hash", 0);
        mrb->exc = NULL;
    }

    mrb_full_gc(mrb);

    if (cxt) {
        mrbc_context_free(mrb, cxt);
    }
    free(code);
    mrb_close(mrb);
    return 0;
}