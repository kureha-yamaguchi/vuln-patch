#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H7 harness: const_get route.
 *
 * Root cause: a Ruby method invoked through mrb_funcall_argv during a
 * table-mutating operation can run incremental GC and sweep an object the
 * rebuild still assumes is live.  const_get() dispatches const_missing via
 * mrb_funcall_argv exactly like obj_hash_code does; const_missing can itself
 * build / mutate hashes with user-defined #hash keys and force GC, driving
 * the same funcall-into-VM-during-table-mutation pattern from a different
 * public entry path (constant resolution) rather than Hash#[]=.
 *
 * Anchor: keep the reference harness's byte-to-API mapping -- pass (data,size)
 * verbatim to mrb_load_string, so the recorded PoC remains a valid seed.
 *
 * Divergence / new route: drive the SAME bytes through mrb_load_nstring_cxt
 * with a live mrbc_context first (so parse/codegen state differs from the
 * plain mrb_load_string path), and prepend a const_missing scaffold that the
 * fuzzer owns -- undefined constant references force const_get ->
 * mrb_funcall_argv(const_missing) which allocates, mutates a hash whose keys
 * define Ruby-level #hash, and pokes GC mid-rebuild.  The script body (the
 * fuzz bytes) controls which constants are referenced and what the override
 * does, so libFuzzer's mutations steer the re-entrant VM dispatch.
 */

static mrb_state *g_mrb;

/* Scaffold: install a const_missing that mutates a hash with user-#hash keys
 * and pokes incremental GC while the table is being rebuilt.  The fuzz body is
 * appended after this so the fuzzer can reference constants / override pieces. */
static const char PREFIX[] =
    "$h = {} rescue nil\n"
    "class K\n"
    "  def initialize(n) @n = n end\n"
    "  def hash\n"
    "    s = (\"x\" * 64)\n"
    "    GC.start rescue nil\n"
    "    @n\n"
    "  end\n"
    "  def eql?(o) false end\n"
    "end\n"
    "class Object\n"
    "  def self.const_missing(name)\n"
    "    h = {}\n"
    "    64.times { |i| h[K.new(i)] = i }\n"
    "    GC.start rescue nil\n"
    "    h[K.new(0)] = :boom\n"
    "    name\n"
    "  end\n"
    "end\n";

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

    /* ---- Route 1 (new): const_missing scaffold + fuzz body via nstring_cxt.
     * Build a composite script: fixed scaffold header then the fuzz bytes as
     * the trailing program text.  References to undefined constants in the
     * body route through const_get -> mrb_funcall_argv(const_missing). */
    size_t prelen = sizeof(PREFIX) - 1;
    char *script = (char *)malloc(prelen + size + 2);
    if (script) {
        memcpy(script, PREFIX, prelen);
        memcpy(script + prelen, data, size);
        script[prelen + size] = '\n';
        script[prelen + size + 1] = '\0';

        mrbc_context *cxt = mrbc_context_new(mrb);
        if (cxt) {
            mrb_load_nstring_cxt(mrb, script, prelen + size + 1, cxt);
            if (mrb->exc) {
                mrb->exc = NULL;
            }
            mrbc_context_free(mrb, cxt);
        }
        free(script);
    }

    /* ---- Anchor: preserve the reference harness mapping so the recorded PoC
     * remains a valid, triggering seed on the vulnerable build. */
    char *code = (char *)malloc(size + 1);
    if (code) {
        memcpy(code, data, size);
        code[size] = '\0';
        mrb_load_string(mrb, code);
        if (mrb->exc) {
            mrb->exc = NULL;
        }
        free(code);
    }

    return 0;
}