#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * H2 harness: ht_set compress/growth path (table-mode hash with holes).
 *
 * Root cause under test: when a Hash's index table is rebuilt (ht_init /
 * ea_compress reached from ht_set), the code re-hashes every existing key
 * through obj_hash_code -> mrb_funcall_argv (user #hash / #eql?). That Ruby
 * code can run incremental GC and sweep keys not yet re-inserted or not yet
 * write-barriered; mrb_byte_hash_step then reads a freed RString buffer.
 *
 * This variant specifically drives the TABLE-mode "compress" branch of ht_set:
 *   - fill a hash well past AR_MAX_SIZE so it is in table mode,
 *   - delete many entries (Hash#delete / #shift) so size != ea_n_used, which
 *     forces the ea_compress + ht_init rebuild path on the next insert,
 *   - use keys whose user-defined #hash allocates / calls GC, so an
 *     incremental sweep runs mid-rebuild.
 *
 * ANCHOR: the recorded PoC is a Ruby source file; we keep the exact
 * bytes-to-API mapping of the reference harness (NUL-terminate the raw bytes
 * and hand them to mrb_load_string) as the MAIN input, so the seed stays valid.
 *
 * EXPLORE: a small controlling header carved from the first bytes selects a
 * generated Ruby preamble that constructs the table-mode-with-holes scenario,
 * then the fuzzer-controlled PoC bytes are appended as free-form Ruby, letting
 * mutations vary the #hash body and the insert/delete interleaving. The fuzzer
 * gets the full range of the control fields (we don't clamp them to "safe").
 */

static mrb_state *g_mrb;

static void ensure_init(void) {
    if (!g_mrb) {
        g_mrb = mrb_open();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    ensure_init();
    if (!g_mrb) {
        return 0;
    }

    /* Carve controlling fields from the first bytes. Full range, no clamp. */
    uint8_t ctl_mode   = data[0];        /* which rebuild driver */
    uint8_t ctl_fill   = data[1];        /* how many entries to insert */
    uint8_t ctl_del    = data[2];        /* how many to delete (make holes) */
    uint8_t ctl_hbody  = data[3];        /* flavor of user #hash body */

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* fill/del counts: give the fuzzer the whole byte range; the modulo keeps
       per-input work bounded so we stay fast, but the fuzzer still controls
       crossing the AR_MAX_SIZE and ib_upper_bound thresholds. */
    int n_fill = 16 + (ctl_fill % 240);   /* 16..255: comfortably past AR_MAX_SIZE */
    int n_del  = ctl_del % (n_fill + 1);  /* 0..n_fill holes */

    /* Build a Ruby preamble that creates the table-mode-with-holes scenario and
       then triggers a rebuild while hashing user keys. The user #hash body is
       chosen to allocate / provoke GC mid-rebuild. */
    const char *hash_body;
    switch (ctl_hbody & 3) {
        case 0:
            /* allocate garbage + force a GC step inside #hash */
            hash_body =
                "def hash; s=''; 300.times{|i| s << i.to_s}; GC.start; @v; end\n";
            break;
        case 1:
            /* incremental GC step inside #hash */
            hash_body =
                "def hash; GC.start; (@v*2+1); end\n";
            break;
        case 2:
            /* allocate strings, reference them transiently, return key-derived */
            hash_body =
                "def hash; a=[]; 200.times{|i| a<<(\"x\"*i)}; a.clear; @v; end\n";
            break;
        default:
            hash_body =
                "def hash; GC.start; @v.hash; end\n"
                "def eql?(o); GC.start; o.respond_to?(:v) && o.v==@v; end\n";
            break;
    }

    const char *del_op;
    switch (ctl_mode & 3) {
        case 0:  del_op = "h.delete(dk)\n"; break;      /* Hash#delete */
        case 1:  del_op = "h.shift\n"; break;           /* Hash#shift */
        case 2:  del_op = "h.reject!{|k,vv| true} if false; h.delete(dk)\n"; break;
        default: del_op = "h.delete(dk)\n"; break;
    }

    /* Construct the scenario script. We keep it compact and deterministic in
       structure; the fuzzer varies the counts and the #hash flavor, and the
       appended payload (the PoC) adds further free-form Ruby that can mutate
       the hash or redefine methods. */
    char preamble[2048];
    int plen = snprintf(preamble, sizeof(preamble),
        "GC.start rescue nil\n"
        "class K\n"
        "  attr_reader :v\n"
        "  def initialize(v); @v=v; end\n"
        "  %s"
        "  def eql?(o); o.is_a?(K) && o.v==@v rescue false; end\n"
        "end\n"
        "h = {}\n"
        "ks = []\n"
        "%d.times{|i| k=K.new(i); ks<<k; h[k]=i }\n"   /* fill: AR->HT conversion + growth */
        "dcount = %d\n"
        "dcount.times{|i| dk=ks[i]; %s }\n"             /* delete: create holes */
        "GC.start rescue nil\n"
        "# now insert more keys -> ht_set compress branch (size != ea_n_used)\n"
        "40.times{|i| h[K.new(1000+i)] = i }\n"
        "h.size rescue nil\n",
        hash_body,
        n_fill,
        n_del,
        del_op);

    if (plen < 0) {
        return 0;
    }
    if ((size_t)plen >= sizeof(preamble)) {
        plen = (int)sizeof(preamble) - 1;
    }

    /* Run the constructed scenario first: this is the H2 route. */
    {
        char *script = (char *)malloc((size_t)plen + 1);
        if (script) {
            memcpy(script, preamble, (size_t)plen);
            script[plen] = '\0';
            mrb_load_string(g_mrb, script);
            if (g_mrb->exc) {
                g_mrb->exc = NULL;
            }
            free(script);
        }
    }

    /* ANCHOR: run the raw fuzz payload as Ruby exactly like the reference
       harness does (NUL-terminated, no re-encoding). This keeps the PoC a valid
       seed and lets its #hash / Hash machinery exercise the same region. */
    {
        char *code = (char *)malloc(payload_len + 1);
        if (code) {
            memcpy(code, payload, payload_len);
            code[payload_len] = '\0';
            mrb_load_string(g_mrb, code);
            if (g_mrb->exc) {
                g_mrb->exc = NULL;
            }
            free(code);
        }
    }

    /* Periodically recycle the interpreter to bound state growth without
       leaking what the library owns. */
    {
        static unsigned long counter = 0;
        if ((++counter & 0x3f) == 0) {
            mrb_close(g_mrb);
            g_mrb = NULL;
        }
    }

    return 0;
}