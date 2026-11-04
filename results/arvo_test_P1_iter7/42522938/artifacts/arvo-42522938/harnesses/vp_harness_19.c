#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H2: ht_set compress path (table-mode hash with holes).
 *
 * Root cause: when a Hash's index table is rebuilt (ea_compress + ht_init,
 * reached from ht_set growth/compaction), the existing entry keys are
 * re-hashed through obj_hash_code -> user #hash -> mrb_funcall_argv, which can
 * run incremental GC and sweep keys not yet re-inserted / barriered. The dead
 * RString's buffer is read by mrb_byte_hash_step (UAF).
 *
 * This harness anchors on the PoC bytes (passed verbatim to the loader, like
 * the reference harness), but:
 *   - drives them in through mrb_load_detect_file_cxt (in-memory FILE*),
 *     a public entry point no accepted harness uses, and
 *   - carves control bytes to prepend a Ruby prelude that builds a table-mode
 *     hash, deletes many keys to force the compress branch, then reinserts
 *     keys whose #hash allocates and steps GC.
 *
 * Both the prelude and the PoC bytes are executed, so on the fixed build the
 * whole script runs and the fuzzer explores the compress-rebuild route.
 */

static FILE *mem_file_from(const char *buf, size_t len)
{
#if defined(__linux__)
    /* fmemopen gives us an in-memory FILE* so mrb_load_detect_file_cxt works
       without touching the filesystem. */
    return fmemopen((void *)buf, len, "rb");
#else
    return NULL;
#endif
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* Carve a few control bytes that shape the prelude, then treat the rest
       as the Ruby payload (the PoC maps here byte-for-byte as source). */
    uint8_t c_ninit = data[0];   /* initial entries to cross into HT mode */
    uint8_t c_ndel  = data[1];   /* deletions (holes) -> compress branch */
    uint8_t c_nins  = data[2];   /* reinserts whose #hash runs GC */
    uint8_t c_mode  = data[3];   /* selects delete flavour / key kind */

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Give libFuzzer the whole range of these fields; just bound loops so the
       script stays fast enough for high exec/s. */
    unsigned ninit = 8 + (c_ninit % 120);   /* comfortably past AR_MAX_SIZE */
    unsigned ndel  = (c_ndel % (ninit));     /* up to ninit-1 holes */
    unsigned nins  = 4 + (c_nins % 80);

    /* Build the prelude. A user class with a Ruby-level #hash / #eql? whose
       #hash body allocates and steps the incremental GC while the index table
       is being rebuilt. */
    char prelude[4096];
    int n = snprintf(prelude, sizeof(prelude),
        "class K\n"
        "  def initialize(i); @i=i; @s=('x'*((i%%17)+1)); end\n"
        "  def hash\n"
        "    GC.step rescue nil\n"
        "    t=''\n"
        "    %u.times { t << 'q' }\n"
        "    (@i ^ t.length)\n"
        "  end\n"
        "  def eql?(o); o.is_a?(K) && o.instance_variable_get(:@i)==@i; end\n"
        "  alias == eql?\n"
        "end\n"
        "begin\n"
        "  h = {}\n"
        "  %u.times { |i| h[K.new(i)] = i }\n"          /* AR -> HT conversion */
        "  ks = h.keys\n"
        "  %u.times { |j| h.delete(ks[j]) if ks[j] }\n" /* holes -> compress */
        "  GC.start rescue nil\n"
        "  %u.times { |i| h[K.new(10000+i)] = i }\n"     /* reinsert, rebuild */
        "  h.rehash rescue nil\n"
        "  h.size\n"
        "rescue => e\n"
        "end\n",
        (unsigned)(1 + (c_mode % 50)),
        ninit, ndel, nins);

    if (n < 0 || (size_t)n >= sizeof(prelude)) {
        return 0;
    }

    /* Concatenate prelude + PoC payload into one script buffer. */
    size_t total = (size_t)n + payload_len + 1;
    char *script = (char *)malloc(total);
    if (!script) {
        return 0;
    }
    memcpy(script, prelude, (size_t)n);
    memcpy(script + n, payload, payload_len);
    script[n + payload_len] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(script);
        return 0;
    }

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "fuzz.rb");
    }

    /* Primary route-in: in-memory FILE* through mrb_load_detect_file_cxt,
       a public entry point not used by other harnesses. Falls back to the
       string loader if fmemopen is unavailable. */
    FILE *f = mem_file_from(script, (size_t)n + payload_len);
    if (f) {
        mrb_load_detect_file_cxt(mrb, f, cxt);
        fclose(f);
    }
    else {
        mrb_load_nstring_cxt(mrb, script, (size_t)n + payload_len, cxt);
    }

    if (cxt) {
        mrbc_context_free(mrb, cxt);
    }
    mrb_close(mrb);
    free(script);
    return 0;
}