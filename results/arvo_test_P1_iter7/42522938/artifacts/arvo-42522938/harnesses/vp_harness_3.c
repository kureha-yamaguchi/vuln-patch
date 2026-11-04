#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: ht_set_without_ib_adjustment via Hash#store.
 *
 * Root cause: when a table-mode Hash is rebuilt / probed, every existing key is
 * re-hashed through obj_hash_code, which calls a user-defined #hash / #eql?
 * through mrb_funcall_argv. That Ruby code can run incremental GC steps while the
 * table is half-built; a key not yet re-inserted or write-barriered can be swept,
 * and ht_set_without_ib_adjustment / obj_hash_code then read the freed RString.
 *
 * The reference harness feeds (data,size) directly to mrb_load_string. We keep
 * that exact bytes-to-API mapping for the main (fuzzer-owned) payload, but we
 * splice it into a scaffold that:
 *   - defines a user class K with Ruby-level #hash and #eql? that allocate and
 *     drive incremental GC (GC.start / string building) during insertion,
 *   - uses Hash#store (the store entry point, distinct from []=) to populate a
 *     Hash past AR_MAX_SIZE so it is in table mode when the fuzzed payload runs.
 *
 * The fuzzed payload is appended after the scaffold so the recorded PoC remains a
 * valid seed and mutations drive new code (fresh store calls, new method bodies,
 * additional keys) through the same re-entrant VM-during-rebuild window.
 */

static const char PRELUDE[] =
    "GC.enable rescue nil\n"
    "class K\n"
    "  def initialize(n); @n = n; end\n"
    "  def hash\n"
    "    s = \"\"\n"
    "    10.times { |i| s << i.to_s }\n"
    "    GC.start rescue nil\n"
    "    @n & 7\n"
    "  end\n"
    "  def eql?(o)\n"
    "    GC.start rescue nil\n"
    "    o.is_a?(K)\n"
    "  end\n"
    "  def ==(o); eql?(o); end\n"
    "end\n"
    "$h = {}\n"
    /* push well past AR_MAX_SIZE via the store entry point to force table mode */
    "40.times { |i| $h.store(K.new(i), i) }\n"
    /* re-store to drive repeated probing/rebuild through user #hash/#eql? */
    "40.times { |i| $h.store(K.new(i), i * 2) }\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    size_t prelude_len = sizeof(PRELUDE) - 1;
    /* total = prelude + newline + fuzzed payload + NUL */
    char *code = (char *)malloc(prelude_len + 1 + size + 1);
    if (!code) {
        return 0;
    }

    memcpy(code, PRELUDE, prelude_len);
    code[prelude_len] = '\n';
    /* same bytes-to-API mapping the reference harness uses for the payload */
    memcpy(code + prelude_len + 1, data, size);
    code[prelude_len + 1 + size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}