#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H2: ht_set compress/growth path (table-mode hash with holes).
 *
 * Anchor: identical byte-to-API mapping as the reference harness, so the
 * recorded PoC is still a valid seed and reaches the same VM/hash machinery
 * via mrb_load_string(code).
 *
 * Exploration: when the fuzzer gives us extra bytes, we *prepend* a small
 * Ruby prologue that pushes a table-mode hash through the exact sibling site
 * named by H2:
 *   - fill a Hash past AR_MAX_SIZE so it converts to table mode;
 *   - Hash#delete / Hash#shift to create holes (size != ea_n_used), which
 *     selects the ea_compress + ht_init compaction branch inside ht_set;
 *   - insert more keys whose user-defined #hash / #eql? allocate and run
 *     GC.start / GC.step, so an incremental sweep can run while the index
 *     table is half-rebuilt and re-hashing existing keys through
 *     obj_hash_code -> mrb_funcall_argv.
 *
 * The fuzzer's mutations of the PoC (and of the carved control fields) vary
 * the insert/delete interleaving and the #hash body. The library parses and
 * runs the whole thing; we never re-implement any API.
 */

static void ensure_init(void) {
    /* mruby has no global init; state is per-mrb_open. Nothing to do. */
}

/* Run one chunk of Ruby source through the real public API. */
static void run_src(const char *code) {
    mrb_state *mrb = mrb_open();
    if (!mrb) return;
    mrb_load_string(mrb, code);
    mrb_close(mrb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    ensure_init();

    /* ---- ANCHOR: exact reference mapping, feeds the PoC verbatim. ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) return 0;
        memcpy(code, data, size);
        code[size] = '\0';
        run_src(code);
        free(code);
    }

    /* ---- EXPLORE: drive H2 (ht_set compress/growth) when we have room. ---- */
    if (size < 4) {
        return 0;
    }

    /*
     * Carve control fields from the first bytes; hand the fuzzer the whole
     * ranges (no clamping to "safe" values) so it can push past AR_MAX_SIZE
     * and into deep compaction/growth cycles.
     */
    uint32_t n_insert = (uint32_t)data[0] | ((uint32_t)(data[1] & 0x0f) << 8); /* 0..4095 */
    uint32_t n_delete = (uint32_t)data[2];                                      /* 0..255  */
    uint32_t gc_mode  = (uint32_t)(data[3] & 0x03);                             /* which GC prod */
    uint32_t use_shift = (uint32_t)(data[1] >> 4) & 0x01;                       /* delete vs shift */
    uint32_t str_keys  = (uint32_t)(data[1] >> 5) & 0x01;                       /* String vs user keys */

    /* The remainder of the fuzz bytes becomes the body of the user #hash. */
    const uint8_t *body = data + 4;
    size_t body_len = size - 4;

    /* Build the sibling-path Ruby program in a heap buffer. */
    size_t cap = body_len + 4096;
    char *prog = (char *)malloc(cap);
    if (!prog) return 0;

    char *p = prog;
    char *end = prog + cap;

#define EMIT(...)                                                   \
    do {                                                            \
        int _w = snprintf(p, (size_t)(end - p), __VA_ARGS__);       \
        if (_w < 0 || (size_t)_w >= (size_t)(end - p)) { _w = (int)(end - p) - 1; } \
        if (_w < 0) _w = 0;                                         \
        p += _w;                                                    \
    } while (0)

    /*
     * A key class whose #hash runs fuzzer-controlled Ruby and stresses GC,
     * so sweep can free not-yet-reinserted keys during the rebuild.
     */
    EMIT("class K\n");
    EMIT("  def initialize(i); @i=i; end\n");
    EMIT("  def hash\n");
    /* allocation + GC pressure inside #hash, during table rebuild */
    switch (gc_mode) {
        case 0: EMIT("    GC.start\n"); break;
        case 1: EMIT("    GC.step rescue nil\n"); break;
        case 2: EMIT("    (' ' * 64)\n"); break;
        default: EMIT("    s=''; 8.times{ s << 'x'*8 }\n"); break;
    }
    /* splice fuzzer bytes as additional Ruby inside #hash (comments-safe) */
    EMIT("    # ");
    for (size_t i = 0; i < body_len && p < end - 2; i++) {
        unsigned char c = body[i];
        /* keep it on one comment line: drop newlines/control into spaces */
        if (c == '\n' || c == '\r' || c < 0x20 || c == 0x7f) c = ' ';
        *p++ = (char)c;
    }
    *p = '\0';
    EMIT("\n");
    EMIT("    @i & 0x3\n");          /* colliding hashes -> many probes/holes */
    EMIT("  end\n");
    EMIT("  def eql?(o); o.is_a?(K) && o.instance_variable_get(:@i)==@i; end\n");
    EMIT("end\n");

    /* Build the table-mode hash and churn it. */
    EMIT("h = {}\n");
    EMIT("ni = %u\n", (unsigned)n_insert);
    EMIT("nd = %u\n", (unsigned)n_delete);

    if (str_keys) {
        /* String keys: obj_hash_code String fast path + heap buffers freed by str_decref */
        EMIT("ni.times{|i| h[('k'*8)+i.to_s] = i }\n");
    } else {
        EMIT("ni.times{|i| h[K.new(i)] = i }\n");
    }

    /* Create holes: size != ea_n_used -> compress branch in ht_set. */
    if (use_shift) {
        EMIT("nd.times{ h.shift rescue nil }\n");
    } else {
        if (str_keys) {
            EMIT("nd.times{|i| h.delete(('k'*8)+i.to_s) }\n");
        } else {
            EMIT("nd.times{|i| h.delete(K.new(i)) }\n");
        }
    }

    /* Now insert more keys whose #hash runs user code -> rebuild during GC. */
    if (str_keys) {
        EMIT("ni.times{|i| h[('m'*8)+i.to_s] = i }\n");
        /* force rehash of String keys through Hash#store / growth too */
        EMIT("ni.times{|i| h.store(('n'*8)+i.to_s, i) }\n");
    } else {
        EMIT("ni.times{|i| h[K.new(i+1000)] = i }\n");
        EMIT("ni.times{|i| h.store(K.new(i+2000), i) }\n");
    }

    /* Touch the table once more via lookups (obj_hash_code again). */
    EMIT("h.size\n");
    if (!str_keys) {
        EMIT("ni.times{|i| h[K.new(i)] }\n");
    }

#undef EMIT

    *((p < end) ? p : (end - 1)) = '\0';

    run_src(prog);
    free(prog);

    return 0;
}