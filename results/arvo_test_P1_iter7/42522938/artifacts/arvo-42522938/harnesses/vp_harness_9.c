#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H5: mrb_hash_set  (ObjectSpace / Hash#store barrier-ordering route)
 *
 * Root cause: during a Hash index-table rebuild (ht_init/ea_compress reached
 * from ht_set / ar_set), each existing key is re-hashed through obj_hash_code,
 * which re-enters the VM for user-defined #hash / #eql?.  That Ruby code can run
 * incremental GC steps while the table is half-built, sweeping a key whose
 * buffer str_decref frees; obj_hash_code -> mrb_str_hash -> mrb_byte_hash_step
 * then reads the freed buffer.
 *
 * mrb_hash_set field-write-barriers the key only AFTER h_set returns, so during
 * the rebuild inside h_set the key is not yet barriered.  This harness drives
 * that barrier-ordering site from Ruby: it builds a Hash under heavy allocation
 * and GC pressure, with user-object and String keys that define #hash / #eql?,
 * crosses the AR_MAX_SIZE and index-bucket growth thresholds, deletes entries to
 * force the ea_compress branch, and exercises ObjectSpace.count_objects(h)
 * (which calls mrb_hash_set repeatedly with symbol/fixnum keys).
 *
 * The fuzz bytes are spliced verbatim (the PoC anchor) as a trailing Ruby
 * fragment after the fuzzer-owned scaffold, so the recorded PoC remains a valid
 * seed and mutations vary the input while the scaffold keeps us inside the
 * right dialect.
 */

static const char PRELUDE[] =
    /* Fuzzer-owned scaffold: build the variant's container so we start inside
       the hash-rebuild-under-GC dialect instead of discovering it from scratch. */
    "GC.start rescue nil\n"
    "class K\n"
    "  def initialize(i); @i=i; @pad='x'*64; end\n"
    "  def hash\n"
    "    GC.start rescue nil\n"           /* run GC inside #hash -> sweep mid-rebuild */
    "    s=''\n"
    "    64.times { s << 'abcdefgh' }\n"  /* allocation pressure inside funcall */
    "    @i\n"
    "  end\n"
    "  def eql?(o); o.is_a?(K) && o.instance_variable_get(:@i)==@i; end\n"
    "  def ==(o); eql?(o); end\n"
    "end\n"
    "begin\n"
    "  h = {}\n"
    "  n = 40\n"
    "  # cross AR_MAX_SIZE -> array-to-hashtable conversion, then ib growth\n"
    "  n.times { |i| h[K.new(i)] = i }\n"
    "  # String keys whose buffers are heap-allocated (non-embedded)\n"
    "  n.times { |i| h[('key_' + i.to_s) * 8] = i }\n"
    "  # deletions leave holes -> ea_compress + ht_init branch\n"
    "  (0...n).step(2) { |i| h.delete(K.new(i)) }\n"
    "  # Hash#store alias path\n"
    "  n.times { |i| h.store(K.new(i + 1000), i) }\n"
    "  GC.start rescue nil\n"
    "  # ObjectSpace.count_objects(h) -> mrb_hash_set with symbol/fixnum keys\n"
    "  if defined?(ObjectSpace) && ObjectSpace.respond_to?(:count_objects)\n"
    "    ObjectSpace.count_objects(h) rescue nil\n"
    "  end\n"
    "  # keep hashing live keys while re-entrant GC may fire\n"
    "  h.each_key { |k| k.hash rescue nil }\n"
    "rescue => e\n"
    "end\n"
    "GC.start rescue nil\n"
    "# --- fuzzer-controlled fragment follows ---\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    size_t prelude_len = sizeof(PRELUDE) - 1;
    char *code = (char *)malloc(prelude_len + size + 1);
    if (!code) {
        return 0;
    }

    memcpy(code, PRELUDE, prelude_len);
    memcpy(code + prelude_len, data, size);
    code[prelude_len + size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Anchor: the fuzz bytes reach the VM via mrb_load_string exactly as the
       reference harness feeds them, but now after the scaffold has already put
       the interpreter into the hash-rebuild-under-GC state. */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}