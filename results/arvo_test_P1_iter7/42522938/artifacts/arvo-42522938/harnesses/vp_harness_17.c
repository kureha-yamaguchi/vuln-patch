#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>
#include <mruby/array.h>
#include <mruby/value.h>

/*
 * H1: ar_set — array-mode hash converting to table mode.
 *
 * Root cause: when a Hash crosses AR_MAX_SIZE, ar_set calls
 * ht_init(...) then ht_set, which re-inserts every existing entry by
 * hashing each key through obj_hash_code -> mrb_funcall_argv(#hash).
 * A Ruby-level #hash that allocates / runs incremental GC can sweep a
 * not-yet-barriered key mid-rebuild; obj_hash_code then re-dispatches
 * String#hash (mrb_str_hash_m -> mrb_byte_hash_step) on the freed
 * RString buffer.
 *
 * NEW ROUTE vs the accepted set:
 *  - The accepted harnesses reach the region through mrb_load_string /
 *    direct mrb_hash_set on a C-built hash.  This harness instead drives
 *    the fuzz bytes as a Ruby PROGRAM PREFIX, then APPENDS a fuzzer-
 *    independent AR->HT conversion driver built around a user class whose
 *    #hash runs GC during the conversion.  We also call the public
 *    mrb_load_nstring_cxt entry with a live mrbc_context (captures errors),
 *    and additionally exercise mrb_hash_merge (a not-yet-exercised region
 *    function) on a C-side hash built from the fuzzed bytes, so that on the
 *    fixed build the new route keeps running and the fuzzer explores it.
 *
 * The anchor (bytes -> Ruby source) is preserved: the fuzz bytes are the
 * head of the executed program, unchanged and NUL-terminated.  Carved
 * control fields select how many keys we force into one Hash (to cross the
 * AR_MAX_SIZE boundary from different sides) and the GC-pressure body.
 */

static mrb_state *g_mrb;

static void ensure_init(void) {
    if (!g_mrb) {
        g_mrb = mrb_open();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    ensure_init();
    if (!g_mrb) return 0;
    mrb_state *mrb = g_mrb;

    /* Carve control fields from the first two bytes, give the fuzzer the
     * full range (no clamp to "safe" values). */
    unsigned nkeys = (unsigned)data[0];     /* 0..255 keys forced into one hash */
    unsigned mode  = (unsigned)data[1];     /* selects GC body + deletion shape */

    /* The remaining bytes are the anchored program prefix: unchanged,
     * NUL-terminated, passed straight to the loader just like the PoC. */
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    char *prefix = (char *)malloc(payload_len + 1);
    if (!prefix) return 0;
    memcpy(prefix, payload, payload_len);
    prefix[payload_len] = '\0';

    /* Build the AR->HT conversion driver appended after the fuzzed prefix.
     * A user class K defines #hash that runs incremental GC and allocates
     * (string building) during the hash-table rebuild.  Inserting enough
     * K instances into one Hash crosses AR_MAX_SIZE and triggers the
     * ht_init/ht_set re-hash-all path targeted by H1. */
    const char *gc_body;
    switch (mode & 3) {
    case 0: gc_body = "GC.start; ('x'*256)"; break;
    case 1: gc_body = "GC.start; (self.to_s * 8); GC.start"; break;
    case 2: gc_body = "a=[]; 64.times{a << ('y'*64)}; GC.start"; break;
    default: gc_body = "GC.start"; break;
    }

    /* Deletion shape: for some modes punch holes so the conversion /
     * compress branch (size != ea_n_used) is exercised too. */
    const char *del_shape = (mode & 4)
        ? "  (n/3).times{|i| h.delete(K.new(i*2)) rescue nil}\n"
        : "";

    /* Minimum key count that reliably crosses AR_MAX_SIZE (which is small,
     * ~16); keep the fuzzer-chosen count but ensure it is big enough. */
    unsigned effective = nkeys;
    if (effective < 40) effective += 40;

    char driver[1024];
    int dn = snprintf(driver, sizeof(driver),
        "\nbegin\n"
        "class K\n"
        "  def initialize(i); @i=i; end\n"
        "  def hash; %s; @i.hash; end\n"
        "  def eql?(o); %s; o.is_a?(K) && o.instance_variable_get(:@i)==@i; end\n"
        "  def ==(o); eql?(o); end\n"
        "end\n"
        "h = {}\n"
        "n = %u\n"
        "n.times{|i| h[K.new(i)] = i}\n"
        "%s"
        "n.times{|i| h[K.new(i)] = i*3}\n"   /* re-insert: forces re-hash of live keys */
        "h.size\n"
        "rescue => e\n"
        "end\n",
        gc_body, gc_body, effective, del_shape);

    if (dn <= 0 || (size_t)dn >= sizeof(driver)) {
        free(prefix);
        return 0;
    }

    size_t full_len = payload_len + (size_t)dn;
    char *full = (char *)malloc(full_len + 1);
    if (!full) {
        free(prefix);
        return 0;
    }
    memcpy(full, prefix, payload_len);
    memcpy(full + payload_len, driver, (size_t)dn);
    full[full_len] = '\0';

    /* Route in through mrb_load_nstring_cxt with a real mrbc_context
     * (captures errors) — a public entry the accepted set reaches, but we
     * drive the AR->HT conversion program through it. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        cxt->capture_errors = TRUE;
        mrb_load_nstring_cxt(mrb, full, full_len, cxt);
        mrbc_context_free(mrb, cxt);
    } else {
        mrb_load_nstring(mrb, full, full_len);
    }
    if (mrb->exc) mrb->exc = NULL;

    /* Second route: build a C-side hash from the fuzzed bytes and run it
     * through mrb_hash_merge (a region function not exercised by the
     * accepted set).  This drives h_set on the merge target, another
     * caller of the same ht_set / obj_hash_code machinery. */
    {
        mrb_value h1 = mrb_hash_new(mrb);
        mrb_value h2 = mrb_hash_new(mrb);
        /* Populate with String keys carved from the payload so growth /
         * conversion happens with real heap-allocated String keys. */
        size_t step = payload_len ? (payload_len / 48 + 1) : 1;
        for (size_t off = 0, idx = 0; off < payload_len && idx < 128; off += step, idx++) {
            size_t klen = step;
            if (off + klen > payload_len) klen = payload_len - off;
            mrb_value k = mrb_str_new(mrb, (const char *)(payload + off), (mrb_int)klen);
            mrb_value v = mrb_fixnum_value((mrb_int)idx);
            if (idx & 1)
                mrb_hash_set(mrb, h1, k, v);
            else
                mrb_hash_set(mrb, h2, k, v);
        }
        /* Merge forces re-insertion (and thus re-hashing) of all of h2's
         * keys into h1, crossing growth/conversion thresholds. */
        mrb_hash_merge(mrb, h1, h2);
        if (mrb->exc) mrb->exc = NULL;
    }

    free(full);
    free(prefix);
    return 0;
}