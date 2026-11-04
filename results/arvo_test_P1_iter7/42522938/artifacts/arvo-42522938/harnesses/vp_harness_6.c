#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H4: obj_hash_code String-key fast path.
 *
 * Root cause: when a Hash's index table is rebuilt (ar->ht conversion or ht
 * growth/compaction), every existing key is re-hashed through obj_hash_code.
 * For a String key, obj_hash_code takes the MRB_TT_STRING fast path and calls
 * mrb_str_hash directly on the key with NO liveness check. If a concurrent
 * incremental GC sweep freed that (heap-allocated, non-embedded) String key's
 * buffer mid-rebuild, mrb_byte_hash_step reads freed memory.
 *
 * Route: build a growing Hash whose keys are large heap-allocated Strings,
 * while running GC steps so sweep can collect a key buffer during the rehash
 * triggered by crossing AR_MAX_SIZE / ib growth thresholds.
 *
 * New route distinct from the plain mrb_load_string anchor:
 *   - uses mrbc_context (mrbc_context_new + mrbc_filename) and the
 *     mrb_load_nstring_cxt public entry point, driving the SAME raw fuzz
 *     bytes as Ruby source but through a context-based loader.
 */

/* Header that forces the String-key-fast-path-under-GC dialect.
 * The fuzz bytes get appended as live Ruby source after this. */
static const char PRELUDE[] =
    "GC.start rescue nil\n"
    "begin; GC.interval_ratio=1; rescue; end\n"
    "h = {}\n"
    "mk = ->(i){ (\"k\" * (8 + (i & 63))) + i.to_s }\n"
    "n = 0\n"
    "while n < 512\n"
    "  k = mk.call(n)\n"
    "  h[k] = (\"v\" * 32)\n"
    "  if (n & 7) == 0\n"
    "    GC.start rescue nil\n"
    "  end\n"
    "  if (n & 15) == 0\n"
    "    (0...4).each { (\"junk\" * 64) }\n"  /* allocation pressure */
    "  end\n"
    "  n += 1\n"
    "end\n"
    "# delete some to force holes -> ea_compress + ht_init rehash\n"
    "d = 0\n"
    "while d < 128\n"
    "  h.delete(mk.call(d * 2))\n"
    "  GC.start rescue nil if (d & 3) == 0\n"
    "  d += 1\n"
    "end\n"
    "# re-insert String keys to re-trigger rehash while GC runs\n"
    "n2 = 512\n"
    "while n2 < 640\n"
    "  h[mk.call(n2)] = (\"w\" * 48)\n"
    "  GC.start rescue nil\n"
    "  n2 += 1\n"
    "end\n"
    "h.size\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    size_t plen = sizeof(PRELUDE) - 1;
    /* total: prelude + newline + raw fuzz bytes (verbatim, no re-encoding) */
    size_t total = plen + 1 + size;
    char *script = (char *)malloc(total + 1);
    if (!script) {
        mrb_close(mrb);
        return 0;
    }

    memcpy(script, PRELUDE, plen);
    script[plen] = '\n';
    /* Anchor: the raw PoC bytes are spliced in verbatim as additional Ruby
     * source, same bytes-to-API mapping as the reference harness. The fuzzer's
     * mutations of these bytes vary the key-building / GC-driving code that
     * surrounds the Hash construction above. */
    memcpy(script + plen + 1, data, size);
    script[total] = '\0';

    /* New route: context-based loader (mrbc_context_new / mrbc_filename /
     * mrb_load_nstring_cxt) rather than the bare mrb_load_string anchor. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "h4_strkey_hash");
        mrb_load_nstring_cxt(mrb, script, total, cxt);
        mrbc_context_free(mrb, cxt);
    } else {
        mrb_load_nstring_cxt(mrb, script, total, NULL);
    }

    free(script);
    mrb_close(mrb);
    return 0;
}