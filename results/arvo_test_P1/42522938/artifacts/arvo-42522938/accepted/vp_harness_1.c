#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>

/*
 * Root cause probe: a String object reachable as a Hash key (or as the
 * receiver of String#hash invoked from a user-defined #hash during
 * obj_hash_code) has its buffer freed by the incremental GC sweep while
 * still being hashed via mrb_str_hash -> mrb_byte_hash -> mrb_byte_hash_step.
 *
 * Route 1 (anchor): exactly the reference mapping, NUL-terminated string
 *                   through mrb_load_string, so the recorded PoC replays.
 * Route 2: re-entrant use of the SAME mrb_state. Stale GC/incremental-sweep
 *          state and objects left by the first run survive into a second
 *          execution (full-length mrb_load_nstring, embedded NULs included),
 *          with explicit GC cycles forced in between so sweeps interleave
 *          with hashing in the second run.
 */

static void reset_exc(mrb_state *mrb) {
    mrb->exc = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    /* Route 1: identical bytes-to-API mapping as the reference harness. */
    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }
    mrb_load_string(mrb, code);
    reset_exc(mrb);

    /* Force GC activity between runs so the incremental sweep interleaves
     * with surviving strings / hash keys from the first execution. */
    mrb_load_string(mrb, "GC.start rescue nil; GC.start rescue nil");
    reset_exc(mrb);

    /* Route 2: re-run in the same state via the length-taking loader,
     * so bytes after an embedded NUL are also parsed. */
    mrb_load_nstring(mrb, code, size);
    reset_exc(mrb);

    /* Route 3: drive the hash-insertion path on whatever the program left
     * behind: rehash large hashes of string keys while GC is churning. */
    mrb_load_string(mrb,
        "begin\n"
        "  h = {}\n"
        "  i = 0\n"
        "  while i < 64\n"
        "    h[(i.to_s * 3)] = i\n"
        "    i += 1\n"
        "  end\n"
        "  GC.start rescue nil\n"
        "  h.rehash rescue nil\n"
        "  h.keys.each { |k| k.hash }\n"
        "rescue Exception\n"
        "end\n");
    reset_exc(mrb);

    mrb_close(mrb);
    free(code);
    return 0;
}